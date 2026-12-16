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
import json
import datetime
import pytz
import logging
import requests
import time
import sys
from tzlocal import get_localzone_name
from urllib3.util.retry import Retry
from requests.adapters import HTTPAdapter
import settings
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


def fetch_current_observation(station_id):
    url = f"https://api.weather.gov/stations/{station_id}/observations/latest"
    try:
        r = session.get(url, timeout=10)
        r.raise_for_status()
        if r.text:
            return r.json().get("properties")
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

def fetch_alerts():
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
        logging.error(f"Failed to fetch alerts: {e}")
        return None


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


def update_alerts_file():
    """Fetch NWS alerts and save them. Returns True on success, False on failure."""
    logging.info("Fetching NWS alerts...")
    active_alerts_from_api = fetch_alerts()
    if active_alerts_from_api is None:
        logging.error("Alert fetch failed; keeping previous alerts file unchanged.")
        return False
    parsed_alerts = []
    for a in active_alerts_from_api:
        props = a.get("properties") if isinstance(a, dict) else None
        if not props:
            continue
        parsed_alerts.append(
            {
                "id": props.get("id") or a.get("id"),
                "event": props.get("event"),
                "locations": (props["geocode"].get("SAME") if isinstance(props.get("geocode"), dict) else None),
                "headline": props.get("headline"),
                "severity": props.get("severity"),
                "expires": props.get("expires"),
                "ends": props.get("ends"),
                **alert_details(props),
            }
        )
    logging.info(f"Found {len(parsed_alerts)} active alerts. Saving alerts file.")
    save_json(settings.WEATHER_ALERTS_FILE, parsed_alerts)
    return True

# Write helpers
def save_json(filepath, data):
    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    temp_path = filepath + ".tmp"
    with open(temp_path, "w") as f:
        json.dump(data, f, indent=2)
    os.replace(temp_path, filepath)

# Main logic
if __name__ == "__main__":
    lock_path = os.path.join(settings.DATA_DIR, "weather_fetcher.lock")
    if not acquire_instance_lock(lock_path):
        logging.warning("Weather fetcher already running. Exiting.")
        sys.exit(0)
    limit_run_time(10 * 60, "Weather fetcher")

    try:
        local_tz = pytz.timezone(get_localzone_name())
        logging.info("Starting weather fetch cycle...")
        # Alerts are the most safety-critical data: fetch them first and on their own,
        # so a failure in points/observations/forecast can never block them.
        alerts_ok = update_alerts_file()

        points, station_ids = nws_points_and_stations()

        if not points:
            logging.critical("Could not fetch NWS point data. Skipping observations and forecast this cycle.")
            sys.exit(0 if alerts_ok else 1)

        try:
            forecast_url = points.get("forecast")

            obs = None

            if station_ids:
                # Only the nearest few: when NWS is struggling, trying every station in the
                # list (often 25+) each run only adds load and delay.
                for station_id in station_ids[:settings.WEATHER_MAX_STATIONS]:
                    logging.info(f"Attempting to fetch data for station ID: {station_id}")
                    current_obs = fetch_current_observation(station_id)
                    
                    if current_obs and current_obs.get("temperature", {}).get("value") is not None:
                        is_fresh, age_minutes = _observation_is_fresh(
                            current_obs, settings.WEATHER_DATA_MAX_AGE_MINUTES
                        )
                        if is_fresh:
                            logging.info(f"Successfully found valid data from station: {station_id}")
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
    except RunTimeLimit:
        pass  # logged; the next run (in 5 minutes) starts fresh
    finally:
        release_instance_lock(lock_path)
