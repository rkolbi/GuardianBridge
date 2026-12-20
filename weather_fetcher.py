# GuardianBridge - A Meshtastic Gateway for Community Resilience
# Copyright (C) 2025 Robert Kolbasowski
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

# weather_fetcher.py

import os
import re
import json
import math
import datetime
import logging
import requests
import time
import sys
from urllib3.util.retry import Retry
from requests.adapters import HTTPAdapter
import settings
import sun_moon
from gb_locks import acquire_instance_lock, release_instance_lock, limit_run_time, RunTimeLimit
from pathlib import Path

# Logging setup
logging.basicConfig(level=getattr(logging, settings.LOG_LEVEL, "INFO"), format="%(asctime)s [%(levelname)s] %(message)s")

# Setup retrying session
session = requests.Session()
retry_strategy = Retry(
    total=settings.HTTP_RETRY_TOTAL,
    backoff_factor=settings.HTTP_RETRY_BACKOFF,
    status_forcelist=[429, 500, 502, 503, 504],
    allowed_methods=["HEAD", "GET", "OPTIONS"]
)
session.mount("https://", HTTPAdapter(max_retries=retry_strategy))
session.headers.update({"User-Agent": settings.USER_AGENT})

# Raw station reports: no retries and short timeouts, so a source that is down costs seconds.
report_session = requests.Session()
report_session.headers.update({"User-Agent": settings.USER_AGENT})
STATION_REPORT_URLS = (
    "https://tgftp.nws.noaa.gov/data/observations/metar/stations/{station}.TXT",   # NWS, newest report
    "https://aviationweather.gov/api/data/metar?ids={station}&hours=3",           # same reports, newest first
)
_REPORT_STATION = re.compile(r"^[A-Z][A-Z0-9]{3}$")   # stations that send reports (airports: KJFK, PHNL)

# Utility functions
def fetch_nws_points():
    url = f"https://api.weather.gov/points/{settings.LATITUDE},{settings.LONGITUDE}"
    try:
        r = session.get(url, timeout=10)
        r.raise_for_status()
        return r.json().get("properties")
    except Exception as e:
        logging.error(f"Failed to fetch NWS point data: {e}")
        return None

def _load_points_cache():
    try:
        with open(settings.NWS_POINTS_CACHE_FILE) as f:
            cache = json.load(f)
    except (OSError, ValueError):
        return None
    if not isinstance(cache, dict) or cache.get("location") != [settings.LATITUDE, settings.LONGITUDE]:
        return None  # the gateway moved: the old grid point and stations no longer apply
    if not isinstance(cache.get("points"), dict) or not isinstance(cache.get("stations"), list):
        return None
    return cache


def fetch_station_ids(stations_url):
    r = session.get(stations_url, timeout=10)
    r.raise_for_status()
    ids = []
    for feature in r.json().get("features", []):  # NWS lists the nearest first
        station_id = (feature.get("properties") or {}).get("stationIdentifier")
        if station_id:
            ids.append(station_id)
    return ids


def nws_points_and_stations(now=None):
    """The grid point (forecast URL) and nearest observation stations for the gateway.

    They only change if the gateway moves, so they are cached for a day instead of being
    asked for every five minutes. When NWS cannot be reached, a cache of any age is used.
    Returns (points, station_ids); points is None when there is neither an answer nor a cache.
    """
    now = time.time() if now is None else now
    cache = _load_points_cache()
    if cache and now - float(cache.get("fetched_at", 0)) < settings.NWS_POINTS_CACHE_HOURS * 3600:
        return cache["points"], cache["stations"]
    points = fetch_nws_points()
    stations = None
    if points and points.get("observationStations"):
        try:
            stations = fetch_station_ids(points["observationStations"])
        except Exception as e:
            logging.error(f"Failed to fetch the NWS observation station list: {e}")
    if points and stations is not None:
        try:
            save_json(settings.NWS_POINTS_CACHE_FILE, {
                "location": [settings.LATITUDE, settings.LONGITUDE], "fetched_at": now,
                "points": {k: points.get(k) for k in ("forecast", "observationStations") if points.get(k)},
                "stations": stations,
            })
        except OSError as e:
            logging.warning(f"Could not save the NWS point cache: {e}")
        return points, stations
    if cache:
        logging.warning("NWS point or station lookup failed; using the saved station list.")
        return cache["points"], cache["stations"]
    return points, (stations or [])


def _metar_time(day, hour, minute, now):
    """A report gives only day of month and UTC time: the latest such moment not in the future."""
    year, month = now.year, now.month
    for _ in range(2):
        try:
            when = datetime.datetime(year, month, day, hour, minute, tzinfo=datetime.timezone.utc)
        except ValueError:
            when = None
        if when is not None and when <= now + datetime.timedelta(minutes=10):
            return when
        month -= 1
        if month < 1:
            year, month = year - 1, 12
    return None


def parse_metar(raw, now=None):
    """A raw station report ("KJFK 191553Z AUTO ... 05/M04 ... RMK ... T00501039") -> an observation
    shaped like api.weather.gov's (temperature, relativeHumidity, timestamp), or None when it has no
    time or no temperature. Temperature to 0.1 °C from the remarks when there, else whole degrees."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    text = " ".join(str(raw or "").split())
    head = re.match(r"^(?:(?:METAR|SPECI) )?(?:COR )?([A-Z0-9]{4}) (\d{2})(\d{2})(\d{2})Z\b", text)
    if not head:
        return None
    when = _metar_time(int(head[2]), int(head[3]), int(head[4]), now)
    if when is None:
        return None
    body, _, remarks = text.partition(" RMK ")
    temp = dew = None
    tenths = re.search(r"\bT([01])(\d{3})(?:([01])(\d{3}))?\b", remarks)
    if tenths:
        temp = (-1 if tenths[1] == "1" else 1) * int(tenths[2]) / 10
        if tenths[3]:
            dew = (-1 if tenths[3] == "1" else 1) * int(tenths[4]) / 10
    else:
        whole = re.search(r"(?:^| )(M?\d{2})/(M?\d{2})?(?= |$)", body)
        if whole:
            temp = float(whole[1].replace("M", "-"))
            dew = float(whole[2].replace("M", "-")) if whole[2] else None
    if temp is None:
        return None
    humidity = None
    if dew is not None:
        vapor = lambda c: math.exp(17.625 * c / (243.04 + c))
        humidity = round(100 * vapor(dew) / vapor(temp), 1)
    return {"temperature": {"unitCode": "wmoUnit:degC", "value": temp},
            "relativeHumidity": {"unitCode": "wmoUnit:percent", "value": humidity},
            "timestamp": when.isoformat(), "rawMessage": text}


def fetch_station_report(station_id):
    """The station's newest raw report as an observation, or None (not a reporting station, no
    report, or both sources unreachable)."""
    if not settings.WEATHER_STATION_REPORTS or not _REPORT_STATION.match(str(station_id or "")):
        return None
    for template in STATION_REPORT_URLS:
        url = template.format(station=station_id)
        try:
            r = report_session.get(url, timeout=(5, 8))
            r.raise_for_status()
            lines = [line.strip() for line in r.text.splitlines() if line.strip()]
        except Exception as e:
            logging.warning(f"Station report for {station_id} unavailable from {url.split('/')[2]}: {e}")
            continue
        if "tgftp" in url:
            lines = lines[-1:]   # first line is the file's date, then the report
        for line in lines:
            obs = parse_metar(line)
            if obs:
                obs["_source"] = "station report"
                return obs
    return None


def fetch_current_observation(station_id):
    """The station's newest full report from api.weather.gov (hourly, plus extra ones when the
    weather changes: those carry a raw report), or None. The readings listed between full reports
    are whole degrees Celsius only and are skipped. A station that never sends full reports: its
    newest reading with a temperature."""
    url = f"https://api.weather.gov/stations/{station_id}/observations?limit=25"
    try:
        r = session.get(url, timeout=10)
        r.raise_for_status()
        if not r.text:
            return None
        listed = [f.get("properties") for f in (r.json().get("features") or []) if isinstance(f, dict)]
        listed = [p for p in listed if isinstance(p, dict)]
        full = [p for p in listed if str(p.get("rawMessage") or "").strip()]
        for obs in full or listed:
            if (obs.get("temperature") or {}).get("value") is None:
                # Listed before NWS filled in the numbers: the raw report inside has them.
                parsed = parse_metar(obs.get("rawMessage"))
                if not parsed:
                    continue
                if (obs.get("relativeHumidity") or {}).get("value") is not None:
                    parsed["relativeHumidity"] = obs["relativeHumidity"]
                obs = parsed
            obs["_source"] = "api.weather.gov"
            return obs
        return None
    except requests.exceptions.JSONDecodeError:
        logging.warning(f"Station {station_id} returned a non-JSON response. It may have no current observation.")
        return None
    except Exception as e:
        logging.error(f"Failed to fetch current observation for station {station_id}: {e}")
        return None

def _parse_observation_timestamp(ts_value):
    if not ts_value:
        return None
    if isinstance(ts_value, str) and ts_value.endswith("Z"):
        ts_value = ts_value[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(ts_value)
    except Exception:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)

def _observation_is_fresh(obs, max_age_minutes):
    obs_ts_raw = obs.get("timestamp") if isinstance(obs, dict) else None
    obs_dt = _parse_observation_timestamp(obs_ts_raw)
    if obs_dt is None:
        return False, None
    now_utc = datetime.datetime.now(datetime.timezone.utc)
    age_minutes = (now_utc - obs_dt).total_seconds() / 60.0
    return age_minutes <= max_age_minutes, age_minutes

def fetch_forecast_periods(forecast_url):
    try:
        r = session.get(forecast_url, timeout=10)
        r.raise_for_status()
        return r.json().get("properties", {}).get("periods", [])
    except Exception as e:
        logging.error(f"Failed to fetch forecast periods from {forecast_url}: {e}")
        return []

_last_alert_error = ""   # why the last fetch_alerts() failed (for the quiet check's own log line)


def fetch_alerts(quiet=False):
    global _last_alert_error
    url = f"https://api.weather.gov/alerts/active?point={settings.LATITUDE},{settings.LONGITUDE}"
    try:
        r = session.get(url, timeout=10)
        r.raise_for_status()
        features = r.json().get("features")
        if not isinstance(features, list):
            raise ValueError("response has no 'features' list")
        return features
    except Exception as e:
        # Return None (not []) so the caller keeps the last known alerts
        # instead of announcing "0 active alerts" because of a network blip.
        _last_alert_error = str(e)[:300]
        if not quiet:
            logging.error(f"Failed to fetch alerts: {e}")
        return None


def alert_is_real(props):
    """NWS marks every alert Actual, Exercise, System, Test or Draft, and the feed carries tests
    (several a day nationwide). Only real ones are sent: a test or an exercise "Tornado Warning"
    must never reach the mesh as if it were real. A missing status is kept (never lose a real one)."""
    status = props.get("status")
    return not status or str(status).strip().lower() == "actual"


ALERT_TEXT_MAX = 8000  # one alert's description or instructions; NWS texts are normally 1-3 KB


def _text(value, limit=ALERT_TEXT_MAX):
    """A clean string from an NWS field (None and non-strings become ''), capped at limit."""
    if not isinstance(value, str):
        return ""
    value = value.replace("\r\n", "\n").strip()
    return value if len(value) <= limit else value[:limit].rstrip() + " ..."


def alert_details(props):
    """The full text of an NWS alert, for the panels' alert popup (the dispatcher ignores these)."""
    params = props.get("parameters") if isinstance(props.get("parameters"), dict) else {}
    nws_headline = params.get("NWSheadline")
    if isinstance(nws_headline, list):
        nws_headline = nws_headline[0] if nws_headline else ""
    return {
        "description": _text(props.get("description")),
        "instruction": _text(props.get("instruction")),
        "area": _text(props.get("areaDesc"), 1500),
        "nws_headline": _text(nws_headline, 500),
        "sent": props.get("sent"),
        "effective": props.get("effective"),
        "onset": props.get("onset"),
        "urgency": _text(props.get("urgency"), 40),
        "certainty": _text(props.get("certainty"), 40),
        "response": _text(props.get("response"), 40),
        "message_type": _text(props.get("messageType"), 40),
        "status": _text(props.get("status"), 40),
        "sender": _text(props.get("senderName"), 200),
    }


def _fallback_headline(props):
    """NWS may leave out the headline (it is optional in CAP), and the dispatcher sends nothing
    without one. Built from fields that do not change between checks, so it is sent once."""
    event = str(props.get("event") or "Weather alert").strip()
    area = " ".join(str(props.get("areaDesc") or "").split())
    if len(area) > 120:
        area = area[:119].rstrip() + "…"
    sent = str(props.get("sent") or props.get("effective") or "")
    return f"{event}{' for ' + area if area else ''}{' (issued ' + sent[:16].replace('T', ' ') + ')' if sent else ''}"


def update_alerts_file(quiet=False):
    """Fetch NWS alerts and save them. Returns True on success, False on failure.
    quiet (the one-minute alerts-only check): log and write only when the alerts changed."""
    if not quiet:
        logging.info("Fetching NWS alerts...")
    active_alerts_from_api = fetch_alerts(quiet=quiet)
    if active_alerts_from_api is None:
        if quiet:
            _quiet_check_failed(_last_alert_error)
        else:
            logging.error("Alert fetch failed; keeping previous alerts file unchanged.")
        return False
    if quiet:
        _quiet_check_worked()
    parsed_alerts, not_real = [], []
    for a in active_alerts_from_api:
        props = a.get("properties") if isinstance(a, dict) else None
        if not props:
            continue
        if not alert_is_real(props):
            not_real.append(f"{props.get('status')} {props.get('event')}")
            continue
        parsed_alerts.append(
            {
                "id": props.get("id") or a.get("id"),
                "event": props.get("event"),
                "locations": (props["geocode"].get("SAME") if isinstance(props.get("geocode"), dict) else None),
                "headline": props.get("headline") or _fallback_headline(props),
                "severity": props.get("severity"),
                "expires": props.get("expires"),
                "ends": props.get("ends"),
                **alert_details(props),
            }
        )
    if not_real and not quiet:
        logging.info(f"Skipped {len(not_real)} NWS alert(s) not marked real: {', '.join(not_real)[:300]}")
    if quiet and _saved_alerts() == parsed_alerts:
        return True
    logging.info(f"Found {len(parsed_alerts)} active alerts. Saving alerts file.")
    save_json(settings.WEATHER_ALERTS_FILE, parsed_alerts)
    return True


# The one-minute check during an outage: logged when it starts failing, then once an hour, and when
# it works again (not 2 lines a minute, which buried everything else in cron.log). The 5-minute
# full run still logs each failure.
ALERTS_CHECK_STATE_FILE = "weather_alerts_check.json"   # in DATA_DIR
ALERTS_FAILING_LOG_EVERY = 3600


def _alerts_check_state_path():
    return os.path.join(settings.DATA_DIR, ALERTS_CHECK_STATE_FILE)


def _quiet_check_failed(error, now=None):
    now = time.time() if now is None else now
    path = _alerts_check_state_path()
    try:
        with open(path) as f:
            state = json.load(f)
        since, last = float(state["failing_since"]), float(state.get("last_logged", 0))
    except (OSError, ValueError, KeyError, TypeError):
        since = last = None
    if since is None:
        logging.error(f"NWS alerts check failed: {error}. Keeping the last alerts; "
                      f"while it keeps failing this is logged once an hour.")
        state = {"failing_since": now, "last_logged": now}
    elif now - last >= ALERTS_FAILING_LOG_EVERY:
        logging.error(f"NWS alerts check still failing ({round((now - since) / 60)} min): {error}. Keeping the last alerts.")
        state = {"failing_since": since, "last_logged": now}
    else:
        return
    try:
        save_json(path, state)
    except Exception as e:   # then every failure is logged, as before
        logging.error(f"Could not save the alerts check state: {e}")


def _quiet_check_worked(now=None):
    path = _alerts_check_state_path()
    if not os.path.exists(path):
        return
    now = time.time() if now is None else now
    try:
        with open(path) as f:
            since = float(json.load(f)["failing_since"])
        logging.info(f"NWS alerts check working again after {round((now - since) / 60)} min.")
    except (OSError, ValueError, KeyError, TypeError):
        pass
    try:
        os.remove(path)
    except OSError as e:
        logging.error(f"Could not remove the alerts check state: {e}")


def _saved_alerts():
    """The alerts file as saved, or None if it cannot be read."""
    try:
        with open(settings.WEATHER_ALERTS_FILE) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None

# Write helpers
def save_json(filepath, data):
    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    temp_path = filepath + ".tmp"
    with open(temp_path, "w") as f:
        json.dump(data, f, indent=2)
    os.replace(temp_path, filepath)

# Main logic
def pick_observation(station_ids):
    """The first of the nearest stations with a fresh temperature reading, or None."""
    obs = None

    if station_ids:
        # Only the nearest few: when NWS is struggling, trying every station in the
        # list (often 25+) each run only adds load and delay.
        for station_id in station_ids[:settings.WEATHER_MAX_STATIONS]:
            logging.info(f"Attempting to fetch data for station ID: {station_id}")
            # The station's raw report and api.weather.gov: the newer complete reading (the raw
            # report on a tie: it has tenths of a degree).
            current_obs = None
            for candidate in (fetch_station_report(station_id), fetch_current_observation(station_id)):
                if not candidate or candidate.get("temperature", {}).get("value") is None:
                    continue
                when = _parse_observation_timestamp(candidate.get("timestamp"))
                best = _parse_observation_timestamp(current_obs.get("timestamp")) if current_obs else None
                if current_obs is None or (when is not None and (best is None or when > best)):
                    current_obs = candidate

            if current_obs and current_obs.get("temperature", {}).get("value") is not None:
                is_fresh, age_minutes = _observation_is_fresh(
                    current_obs, settings.WEATHER_DATA_MAX_AGE_MINUTES
                )
                if is_fresh:
                    logging.info(f"Successfully found valid data from station: {station_id} "
                                 f"({current_obs.get('_source', 'api.weather.gov')}, {current_obs.get('timestamp')})")
                    obs = current_obs
                    obs["_station_id"] = station_id
                    obs["_age_minutes"] = age_minutes
                    break
                else:
                    age_note = f"{age_minutes:.1f} min" if age_minutes is not None else "unknown age"
                    logging.warning(
                        f"Station {station_id} has stale observation data ({age_note}). Trying next station."
                    )
            else:
                logging.warning(f"Station {station_id} has no recent temperature data. Trying next station.")
    return obs


def run_cycle():
    """One fetch: alerts first, then observation and forecast. Returns the exit code."""
    logging.info("Starting weather fetch cycle...")
    # Alerts are the most safety-critical data: fetch them first and on their own,
    # so a failure in points/observations/forecast can never block them.
    alerts_ok = _alerts_step(quiet=False)

    if settings.SUN_MOON_TIMES:
        # Once a year (plus next year's in December); offline after that. Never blocks the rest.
        try:
            sun_moon.update_cache(settings.SUN_MOON_FILE, settings.LATITUDE, settings.LONGITUDE)
        except Exception as e:
            logging.error(f"Sun and moon times update failed: {e}")

    points, station_ids = nws_points_and_stations()

    if not points:
        logging.critical("Could not fetch NWS point data. Skipping observations and forecast this cycle.")
        return 0 if alerts_ok else 1

    try:
        forecast_url = points.get("forecast")

        obs = pick_observation(station_ids)

        if obs:
            temp_c = obs.get("temperature", {}).get("value")
            humidity = obs.get("relativeHumidity", {}).get("value")
            obs_timestamp = obs.get("timestamp")
            station_id = obs.get("_station_id")
            obs_age_minutes = obs.get("_age_minutes")
            data = {
                "temperature_f": round((temp_c * 9/5) + 32) if temp_c is not None else "N/A",
                "humidity": round(humidity) if humidity is not None else "N/A",
                "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "observation_time": obs_timestamp,
                "station_id": station_id,
                "observation_age_minutes": round(obs_age_minutes, 1) if obs_age_minutes is not None else None,
            }
            save_json(settings.WEATHER_CURRENT_FILE, data)
        else:
            # Keep the last good observation; its timestamp shows it is aging.
            if os.path.exists(settings.WEATHER_CURRENT_FILE):
                logging.error("Could not retrieve valid observation data from any nearby station. Keeping last observation.")
            else:
                logging.error("Could not retrieve valid observation data from any nearby station. Writing N/A.")
                data = {
                    "temperature_f": "N/A",
                    "humidity": "N/A",
                    "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                    "observation_time": None,
                    "station_id": None,
                    "observation_age_minutes": None,
                }
                save_json(settings.WEATHER_CURRENT_FILE, data)

        if forecast_url:
            forecast = fetch_forecast_periods(forecast_url)
        if forecast_url and forecast:
            forecast_data = {
                # --- TIMESTAMP CHANGE ---
                "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "periods": forecast
            }
            save_json(settings.WEATHER_FORECAST_FILE, forecast_data)

    except Exception as e:
        logging.error(f"An error occurred during weather/forecast fetch: {e}")

    if alerts_ok:
        # .lastrun marks a cycle where alerts are known-current; the admin panel
        # health check turns yellow when it ages, which is what we want on failures.
        try:
            Path(settings.WEATHER_FETCHER_LASTRUN_FILE).touch()
        except Exception as e:
            logging.error(f"Could not create .lastrun file: {e}")
    logging.info("Weather fetch cycle complete.")
    return 0


_fema_session = None


def update_fema_alerts(quiet=False):
    """Local and state emergency alerts (fema_alerts.py). Never stops the weather run.
    Its own session without retries: a slow FEMA server must not push the one-minute check past
    its time limit (each request is tried once; what fails is tried again next minute)."""
    global _fema_session
    try:
        import fema_alerts
        if _fema_session is None:
            _fema_session = requests.Session()
            _fema_session.headers.update({"User-Agent": settings.USER_AGENT})
        fema_alerts.update(_fema_session, quiet=quiet)
    except RunTimeLimit:
        raise
    except Exception as e:
        logging.error(f"FEMA alerts check failed: {e}")


ALERTS_ONLY_SECONDS = 45   # the one-minute check always ends before the next minute's run


def _alerts_lock_path():
    return os.path.join(settings.DATA_DIR, "weather_alerts.lock")


def _alerts_step(quiet):
    """NWS then FEMA alerts, under their own lock: two runs never write the alerts files in the
    wrong order. Held only for this step, so a full fetch that is slow afterwards (forecast and
    observations, retried while api.weather.gov struggles, often during severe weather) never
    stops the one-minute alert checks. Returns the NWS result (True if read), or True when
    another run is doing the alerts right now."""
    path = _alerts_lock_path()
    if not acquire_instance_lock(path):
        if not quiet:
            logging.info("Alerts are being checked by another run right now; skipping them here.")
        return True
    try:
        ok = update_alerts_file(quiet=quiet)
        update_fema_alerts(quiet=quiet)   # after NWS: it can never delay the NWS alerts
        return ok
    finally:
        release_instance_lock(path)


def main(argv=None):
    """Full fetch (cron, every 5 minutes), or with --alerts-only just the NWS alerts (cron, the
    minutes in between), so a new warning reaches the mesh within about a minute."""
    alerts_only = "--alerts-only" in (sys.argv[1:] if argv is None else argv)
    if alerts_only:
        limit_run_time(ALERTS_ONLY_SECONDS, "Alerts check")
        try:
            return 0 if _alerts_step(quiet=True) else 1   # takes only the alerts lock
        except RunTimeLimit:
            return 0   # logged; the next run starts fresh
    # The full fetch: one at a time (its alerts step also takes the alerts lock).
    lock_path = os.path.join(settings.DATA_DIR, "weather_fetcher.lock")
    if not acquire_instance_lock(lock_path):
        logging.warning("Weather fetcher already running. Exiting.")
        return 0
    limit_run_time(10 * 60, "Weather fetcher")
    try:
        return run_cycle()
    except RunTimeLimit:
        pass  # logged; the next run starts fresh
    finally:
        release_instance_lock(lock_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
