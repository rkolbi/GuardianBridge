# GuardianBridge Settings
#
# This file contains configuration parameters for the GuardianBridge application.
# It loads settings from environment variables, typically defined in a .env file,
# and provides default values where environment variables are not set.
#
# For more information on GuardianBridge, please refer to the project documentation.
#
# Copyright (C) 2025 Robert Kolbasowski
# License: GNU General Public License v3.0 or later (see LICENSE file for details)

# settings.py

import os
import logging
from datetime import datetime
from dotenv import load_dotenv

# Load environment variables from .env file
# This allows for flexible configuration without modifying the code directly.
load_dotenv()

def _getenv_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    raw = str(raw).strip()
    if raw == "":
        return default
    try:
        return int(raw)
    except (TypeError, ValueError):
        logging.warning("Invalid %s=%r; using %r", name, raw, default)
        return default

def _getenv_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None:
        return default
    raw = str(raw).strip()
    if raw == "":
        return default
    try:
        return float(raw)
    except (TypeError, ValueError):
        logging.warning("Invalid %s=%r; using %r", name, raw, default)
        return default

def _getenv_bool(name, default):
    raw = os.getenv(name)
    if raw is None:
        return default
    value = raw.strip().lower()
    if value in ("true", "1", "yes", "on", "t"):
        return True
    if value in ("false", "0", "no", "off", "f"):
        return False
    logging.warning("Invalid %s=%r; using %r", name, raw, default)
    return default


def _interval(name, default):
    value = _getenv_int(name, default)
    if value < 1:
        logging.warning("Invalid %s=%r; using 1", name, value)
        return 1
    return value


def _forecast_time(name, default):
    value = os.getenv(name, default).strip()
    if not value:
        return ""
    try:
        datetime.strptime(value, "%H:%M")
        if len(value) != 5:
            raise ValueError()
    except ValueError:
        logging.warning("Invalid %s=%r; expected HH:MM, skipping", name, value)
        return ""
    return value


# --- Core Application Settings ---
# Geographic coordinates for the GuardianBridge's location.
# Used for location-based services like weather fetching and map tile downloads.
LATITUDE = _getenv_float("LATITUDE", 30.0000)
LONGITUDE = _getenv_float("LONGITUDE", -90.0000)
# Logging level for the application (e.g., "DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL").
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")
# Human-readable server identity used in mesh command responses and UI context.
SERVER_NAME = (os.getenv("SERVER_NAME", "GuardianBridge") or "GuardianBridge").strip()
# Server software version string used in mesh command responses.
SERVER_VERSION = (os.getenv("SERVER_VERSION", "v1.6.0") or "v1.6.0").strip()

# --- Meshtastic Interface Settings ---
# Serial port where the Meshtastic device is connected (e.g., "/dev/ttyUSB0" on Linux).
# If not set, the Meshtastic library will attempt to auto-detect.
MESHTASTIC_PORT = (os.getenv("MESHTASTIC_PORT") or "").strip()
if MESHTASTIC_PORT.lower() in ("", "none", "auto"):
    MESHTASTIC_PORT = None  # let the meshtastic library auto-detect
# Max bytes for a single Meshtastic text message payload (conservative default).
MAX_MESH_TEXT_LEN = _getenv_int("MAX_MESH_TEXT_LEN", 180)

# --- Email Gateway Configuration ---
# Email address used by GuardianBridge for sending and receiving messages.
EMAIL_USER = os.getenv("EMAIL_USER", "")
# Password for the EMAIL_USER account.
EMAIL_PASS = os.getenv("EMAIL_PASS", "")
# IMAP server address for incoming emails (e.g., "imap.gmail.com").
IMAP_SERVER = os.getenv("IMAP_SERVER", "")
# IMAP server port (default is 993 for SSL/TLS).
IMAP_PORT = _getenv_int("IMAP_PORT", 993)
# SMTP server address for outgoing emails (e.g., "smtp.gmail.com").
SMTP_SERVER = os.getenv("SMTP_SERVER", IMAP_SERVER)
# SMTP server port (default is 587 for STARTTLS).
SMTP_PORT = _getenv_int("SMTP_PORT", 587)
# Name of the IMAP folder where processed emails are moved.
TRASH_FOLDER_NAME = os.getenv("TRASH_FOLDER_NAME", "Trash")
# Maximum length of an email body that will be processed or sent over Meshtastic.
MAX_EMAIL_BODY_LEN = _getenv_int("MAX_EMAIL_BODY_LEN", 200)

# --- Data File Paths ---
# Base directory for all GuardianBridge data files.
BASE_DIR = "/opt/GuardianBridge"
DATA_DIR = os.path.join(BASE_DIR, "data")
# SQLite database file for high-traffic data (subscribers, node status, logs).
DB_PATH = os.path.join(DATA_DIR, "guardianbridge.db")
# Directory for automatic scheduled DB backups.
AUTO_BACKUP_DIR = os.path.join(BASE_DIR, "AutoBackUp")
# JSON cache path used by APIs and diagnostics.
NODE_STATUS_FILE = os.path.join(DATA_DIR, "node_status.json")
# Subscriber updates are persisted in SQLite (this path is kept for lock/file utility calls).
SUBSCRIBERS_FILE = os.path.join(DATA_DIR, "subscribers.json")
# Legacy lock-path retained for email processor file-lock semantics.
OUTGOING_EMAIL_FILE = os.path.join(DATA_DIR, "outgoing_emails.json")
# Path to the JSON file storing current weather conditions.
WEATHER_CURRENT_FILE = os.path.join(DATA_DIR, "weather_current.json")
# Path to the JSON file storing weather forecast data.
WEATHER_FORECAST_FILE = os.path.join(DATA_DIR, "weather_forecast.json")
# Path to the JSON file storing active NWS weather alerts.
WEATHER_ALERTS_FILE = os.path.join(DATA_DIR, "nws_alerts.json")
# Path to the JSON file storing the dispatcher's operational state.
DISPATCHER_STATE_FILE = os.path.join(DATA_DIR, "dispatcher_state.json")
# Path to the JSON file storing the dispatcher's current status.
DISPATCHER_STATUS_FILE = os.path.join(DATA_DIR, "dispatcher_status.json")
# JSON cache/compatibility path used by tests and tooling.
DISPATCHER_JOBS_FILE = os.path.join(DATA_DIR, "dispatcher_jobs.json")
# Path to a timestamp file indicating the last successful run of the weather fetcher.
WEATHER_FETCHER_LASTRUN_FILE = os.path.join(DATA_DIR, "weather_fetcher.lastrun")
# Path to a timestamp file indicating the last successful run of the email processor.
EMAIL_PROCESSOR_LASTRUN_FILE = os.path.join(DATA_DIR, "email_processor.lastrun")
# JSON cache/compatibility path used by tests and tooling.
FAILED_DM_QUEUE_FILE = os.path.join(DATA_DIR, "failed_dm_queue.json")
# JSON cache/compatibility path used by tests and tooling.
SOS_LOG_FILE = os.path.join(DATA_DIR, "sos_log.json") 
# Path to a text file containing instructions for SOS email notifications.
SOS_EMAIL_INSTRUCTIONS_FILE = os.path.join(DATA_DIR, "sos_email_instructions.txt")
EMAIL_BLOCKLIST_FILE = os.path.join(DATA_DIR, 'email_blocklist.json')

# --- Scheduled Broadcast Intervals ---
# Frequency (in minutes) for broadcasting NWS weather alerts.
WEATHER_ALERT_INTERVAL_MINS = _interval("WEATHER_ALERT_INTERVAL_MINS", 15)
# Frequency (in minutes) for broadcasting current weather conditions.
WEATHER_UPDATE_INTERVAL_MINS = _interval("WEATHER_UPDATE_INTERVAL_MINS", 30)
# Max age (in minutes) for weather observations before they are treated as stale.
WEATHER_DATA_MAX_AGE_MINUTES = _getenv_int("WEATHER_DATA_MAX_AGE_MINUTES", 120)
WEATHER_MAX_STATIONS = max(1, _getenv_int("WEATHER_MAX_STATIONS", 5))  # nearest observation stations tried per run
# Also read each station's raw report (METAR) from NWS: it has a new reading minutes after the
# station sends it, while api.weather.gov can be an hour or more behind.
WEATHER_STATION_REPORTS = _getenv_bool("WEATHER_STATION_REPORTS", True)
NWS_POINTS_CACHE_FILE = os.path.join(DATA_DIR, "nws_points_cache.json")
NWS_POINTS_CACHE_HOURS = 24
# Minutes before a node is considered stale in the UI.
STALE_NODE_MINUTES = _getenv_int("STALE_NODE_MINUTES", 120)

# --- Rate Limiting ---
# Maximum number of commands allowed per sender within a rolling window (0 disables burst limiting).
COMMAND_BURST_LIMIT = _getenv_int("COMMAND_BURST_LIMIT", 8)
# Window size in seconds for command burst limiting.
COMMAND_BURST_WINDOW_SECONDS = _getenv_int("COMMAND_BURST_WINDOW_SECONDS", 30)
# Minimum seconds between accepted commands from the same sender (0 disables cooldown).
COMMAND_COOLDOWN_SECONDS = max(0.0, _getenv_float("COMMAND_COOLDOWN_SECONDS", 1.0))
# Minimum spacing between outbound mesh sends to reduce radio congestion.
MIN_SEND_INTERVAL_SECONDS = max(0.1, _getenv_float("MIN_SEND_INTERVAL_SECONDS", 0.6))
# Warn threshold (milliseconds) for command queue wait time (enqueue -> dequeue).
COMMAND_QUEUE_WAIT_WARN_MS = _getenv_int("COMMAND_QUEUE_WAIT_WARN_MS", 1500)
# Warn threshold (milliseconds) for command handler execution time.
COMMAND_HANDLER_WARN_MS = _getenv_int("COMMAND_HANDLER_WARN_MS", 2500)
# Warn threshold (milliseconds) for send queue wait time (enqueue -> dequeue).
SEND_QUEUE_WAIT_WARN_MS = _getenv_int("SEND_QUEUE_WAIT_WARN_MS", 3000)
# Warn threshold (milliseconds) for radio send execution time.
SEND_EXEC_WARN_MS = _getenv_int("SEND_EXEC_WARN_MS", 2000)
# Retention for processed command receipts used for idempotency.
COMMAND_RECEIPT_TTL_HOURS = _getenv_int("COMMAND_RECEIPT_TTL_HOURS", 72)
# Maximum delivery attempts for queued command jobs before dead-lettering.
COMMAND_JOB_MAX_ATTEMPTS = _getenv_int("COMMAND_JOB_MAX_ATTEMPTS", 5)
# Maximum seconds a worker can hold a claimed command job lease before it can be reclaimed.
COMMAND_JOB_LEASE_SECONDS = _getenv_int("COMMAND_JOB_LEASE_SECONDS", 30)
# Base retry delay (seconds) for failed command jobs.
COMMAND_JOB_RETRY_BASE_SECONDS = _getenv_int("COMMAND_JOB_RETRY_BASE_SECONDS", 2)
# Maximum retry delay (seconds) for failed command jobs.
COMMAND_JOB_RETRY_MAX_SECONDS = _getenv_int("COMMAND_JOB_RETRY_MAX_SECONDS", 300)
# Number of queued command jobs processed per scheduler tick.
COMMAND_JOB_BATCH_SIZE = _getenv_int("COMMAND_JOB_BATCH_SIZE", 20)
# Poll interval (seconds) for command job processing.
COMMAND_JOB_POLL_SECONDS = max(0.1, _getenv_float("COMMAND_JOB_POLL_SECONDS", 0.5))
# Retention for completed/failed command jobs.
COMMAND_JOB_RETENTION_HOURS = _getenv_int("COMMAND_JOB_RETENTION_HOURS", 168)
# Maximum number of incoming emails allowed per sender within a rolling window (0 disables email rate limiting).
EMAIL_RATE_LIMIT_MAX = _getenv_int("EMAIL_RATE_LIMIT_MAX", 6)
# Window size in seconds for email rate limiting.
EMAIL_RATE_LIMIT_WINDOW_SECONDS = _getenv_int("EMAIL_RATE_LIMIT_WINDOW_SECONDS", 300)
# Persistent state for email rate limiting.
EMAIL_RATE_LIMIT_FILE = os.path.join(DATA_DIR, "email_rate_limit.json")
# Max rows to retain in the outgoing email quarantine table.
OUTGOING_EMAIL_QUARANTINE_MAX = _getenv_int("OUTGOING_EMAIL_QUARANTINE_MAX", 500)

# --- Daily Forecast Broadcast Times ---
# Times of day (HH:MM) when daily weather forecasts are broadcast.
# These values are read from environment variables and can be configured.
morning_time = _forecast_time("FORECAST_MORNING_SEND_TIME", "07:00")
afternoon_time = _forecast_time("FORECAST_AFTERNOON_SEND_TIME", "19:00")

# A list of valid forecast send times, filtering out any empty entries.
FORECAST_SEND_TIMES = [t for t in [morning_time, afternoon_time] if t]
# Sunrise/sunset and moonrise/moonset (U.S. Naval Observatory yearly tables, downloaded once a
# year for LATITUDE/LONGITUDE and used offline) added to the forecast messages.
SUN_MOON_TIMES = _getenv_bool("SUN_MOON_TIMES", True)
SUN_MOON_FILE = os.path.join(DATA_DIR, "sun_moon.json")


# --- HTTP Request Configuration (for weather_fetcher.py) ---
# User-Agent string for HTTP requests to external APIs (e.g., weather.gov).
USER_AGENT = "MeshtasticGateway/1.0"
# Total number of retries for failed HTTP requests.
HTTP_RETRY_TOTAL = 3
# Backoff factor for retrying HTTP requests (e.g., 2 means 1s, 2s, 4s delays).
HTTP_RETRY_BACKOFF = 2

# --- SOS Notification Settings ---
# Boolean flags to enable/disable email notifications for different SOS types.
SOS_EMAIL_ENABLED = _getenv_bool("SOS_EMAIL_ENABLED", False)
SOSM_EMAIL_ENABLED = _getenv_bool("SOSM_EMAIL_ENABLED", False)
SOSF_EMAIL_ENABLED = _getenv_bool("SOSF_EMAIL_ENABLED", False)
SOSP_EMAIL_ENABLED = _getenv_bool("SOSP_EMAIL_ENABLED", False)
# Treat SOS/SOSM/SOSF/SOSP sent on the public channel (not a DM to the gateway) as a real SOS.
PUBLIC_CHANNEL_SOS_ENABLED = _getenv_bool("PUBLIC_CHANNEL_SOS_ENABLED", False)
# Lists of email addresses to receive notifications for different SOS types.
SOS_EMAIL_RECIPIENTS = [email.strip() for email in os.getenv("SOS_EMAIL_RECIPIENTS", "").split(',') if email.strip()]
SOSM_EMAIL_RECIPIENTS = [email.strip() for email in os.getenv("SOSM_EMAIL_RECIPIENTS", "").split(',') if email.strip()]
SOSF_EMAIL_RECIPIENTS = [email.strip() for email in os.getenv("SOSF_EMAIL_RECIPIENTS", "").split(',') if email.strip()]
SOSP_EMAIL_RECIPIENTS = [email.strip() for email in os.getenv("SOSP_EMAIL_RECIPIENTS", "").split(',') if email.strip()]

# --- SOS Escalation Timers ---
# Time (in minutes) before an unacknowledged SOS alert escalates.
SOS_ACK_TIMEOUT_MINS = _getenv_int("SOS_ACK_TIMEOUT_MINS", 5)
# Interval (in minutes) for sending check-in pings to active SOS users.
SOS_CHECKIN_INTERVAL_MINS = _getenv_int("SOS_CHECKIN_INTERVAL_MINS", 5)
# Maximum number of failed check-in attempts before an SOS user is marked as unresponsive.
SOS_CHECKIN_MAX_ATTEMPTS = _getenv_int("SOS_CHECKIN_MAX_ATTEMPTS", 3)
# Temporary group inactivity timeout (days) before auto-expiry.
TEMP_GROUP_TTL_DAYS = _getenv_int("TEMP_GROUP_TTL_DAYS", 14)
# Automatic DB backup interval in hours (0 disables periodic backups).
AUTO_BACKUP_INTERVAL_HOURS = _getenv_int("AUTO_BACKUP_INTERVAL_HOURS", 6)
# Automatic DB backups are kept in tiers: the newest AUTO_BACKUP_RECENT (2 days at one every 6 hours),
# then the newest one of each day for AUTO_BACKUP_DAILY_DAYS days. Older ones are deleted.
AUTO_BACKUP_RECENT = max(1, _getenv_int("AUTO_BACKUP_RECENT", 8))
AUTO_BACKUP_DAILY_DAYS = max(0, _getenv_int("AUTO_BACKUP_DAILY_DAYS", 14))
# Upper limit on the number of automatic backups kept in AUTO_BACKUP_DIR. 0 = no count limit.
AUTO_BACKUP_KEEP = _getenv_int("AUTO_BACKUP_KEEP", 56)
# The automatic backups together may use at most this many MB; the oldest are deleted first (the newest
# is always kept). 0 = no size limit. Protects small SD cards when the database grows.
AUTO_BACKUP_MAX_MB = max(0, _getenv_int("AUTO_BACKUP_MAX_MB", 500))
# Consecutive radio send failures (serial/IO errors) before the dispatcher exits so systemd restarts it.
RADIO_MAX_CONSECUTIVE_SEND_FAILURES = _getenv_int("RADIO_MAX_CONSECUTIVE_SEND_FAILURES", 5)

# --- NOAA WEATHER RADIO (RTL-SDR) ---
# Decode NOAA Weather Radio SAME alerts when an RTL-SDR dongle is attached (works without internet).
NOAA_SDR_ENABLED = _getenv_bool("NOAA_SDR_ENABLED", True)
# NOAA Weather Radio frequency in MHz (162.400-162.550). Blank = scan and use the strongest station.
NOAA_FREQUENCY_MHZ = (os.getenv("NOAA_FREQUENCY_MHZ") or "").strip()
# auto = scan and use the strongest station; manual = always NOAA_FREQUENCY_MHZ.
# Unset: manual if a frequency is given, otherwise auto (older installs).
NOAA_FREQUENCY_MODE = (os.getenv("NOAA_FREQUENCY_MODE") or ("manual" if NOAA_FREQUENCY_MHZ else "auto")).strip().lower()
# MAP "Scan now" creates this file; the receiver scans all channels and removes it.
NOAA_SCAN_REQUEST_FILE = os.path.join(DATA_DIR, "noaa_scan_request")
# Comma-separated SAME/FIPS location codes to accept (e.g. 019163). Blank = accept every alert heard.
SAME_FIPS_CODES = [c.strip() for c in os.getenv("SAME_FIPS_CODES", "").split(",") if c.strip()]
NOAA_SDR_GAIN = (os.getenv("NOAA_SDR_GAIN") or "").strip()  # blank = automatic gain
NOAA_SDR_PPM = _getenv_int("NOAA_SDR_PPM", 0)
SAME_ALERTS_FILE = os.path.join(DATA_DIR, "same_alerts.json")
# Local and state emergency alerts from FEMA's public IPAWS feed (fema_alerts.py), for SAME_FIPS_CODES.
FEMA_ALERTS_ENABLED = _getenv_bool("FEMA_ALERTS_ENABLED", True)
FEMA_ALERTS_FILE = os.path.join(DATA_DIR, "fema_alerts.json")
SAME_RECEIVER_STATUS_FILE = os.path.join(DATA_DIR, "same_receiver_status.json")
# Live station audio for the MAP/MOP "Weather radio" button (noaa_audio.py). Off = the receiver
# pipes rtl_fm straight into the decoder exactly as before.
NOAA_AUDIO_ENABLED = _getenv_bool("NOAA_AUDIO_ENABLED", True)
# Warn when the receiver hears only static (antenna down): see noaa_audio.SignalMonitor.
NOAA_SIGNAL_CHECK = _getenv_bool("NOAA_SIGNAL_CHECK", True)
NOAA_AUDIO_SOCKET = os.path.join(DATA_DIR, "noaa_audio.sock")
# The first message of a new life-threatening warning (tornado, severe thunderstorm, flash flood,
# extreme wind, tsunami, evacuation, civil danger...) is sent as a Meshtastic alert, which phone
# apps show as an urgent notification. "critical" (default), "all" (every warning) or "off" (plain
# text, as before). Tests, watches, statements, reminders and retries are always plain text.
MESH_URGENT_ALERTS = (os.getenv("MESH_URGENT_ALERTS") or "critical").strip().lower()
if MESH_URGENT_ALERTS not in ("critical", "all", "off"):
    MESH_URGENT_ALERTS = "critical"

# --- ADMIN NOTIFICATIONS & CONNECTIVITY ---
# Extra email addresses for admin notifications (ADMIN-tagged subscribers with an email are always included).
ADMIN_ALERT_EMAILS = [e.strip() for e in os.getenv("ADMIN_ALERT_EMAILS", "").split(",") if e.strip()]
# Daily "gateway OK" summary to admins (HH:MM, 24h). Blank = 08:00; "off" disables.
ADMIN_HEARTBEAT_TIME = (os.getenv("ADMIN_HEARTBEAT_TIME") or "08:00").strip()
if ADMIN_HEARTBEAT_TIME.lower() in ("off", "none", "disabled", "0"):
    ADMIN_HEARTBEAT_TIME = ""
# Minimum minutes between repeats of the same admin notification.
ADMIN_ALERT_COOLDOWN_MINS = _getenv_int("ADMIN_ALERT_COOLDOWN_MINS", 30)
# Internet is reported down only after this many minutes of failed checks (rides out brief Starlink drops),
# and reported restored after this many minutes of successful checks.
INTERNET_DOWN_AFTER_MINS = _getenv_int("INTERNET_DOWN_AFTER_MINS", 10)
INTERNET_UP_AFTER_MINS = _getenv_int("INTERNET_UP_AFTER_MINS", 3)
# Warn admins when free disk space on the data drive falls below this percentage.
DISK_FREE_WARN_PERCENT = _getenv_int("DISK_FREE_WARN_PERCENT", 5)
# Where scripts/copy_backups_to_usb.py stores off-disk backup copies.
EXTERNAL_BACKUP_DIR = (os.getenv("EXTERNAL_BACKUP_DIR", "/mnt/USB/GuardianBridge-backups") or "").strip()

# --- SOS RESPONDER REACHABILITY, DRILLS, WELFARE CHECKS ---
# A responder whose radio has not been heard for this many hours counts as unreachable.
# If every responder for an SOS is unreachable, the SOS goes to all responders and admins
# and network-wide immediately instead of waiting for the ACK timeout. 0 disables.
SOS_RESPONDER_STALE_HOURS = _getenv_int("SOS_RESPONDER_STALE_HOURS", 6)
# "SOS TEST" drills by admins end automatically after this many minutes.
SOS_DRILL_MAX_MINS = _getenv_int("SOS_DRILL_MAX_MINS", 30)
# Welfare check: remind people who have not answered after this many minutes (0 = no reminder).
WELFARE_REMIND_MINS = _getenv_int("WELFARE_REMIND_MINS", 30)
# Welfare checks close automatically after this many hours.
WELFARE_AUTO_CLOSE_HOURS = _getenv_int("WELFARE_AUTO_CLOSE_HOURS", 24)
# Safety timer (TIMER <min>): remind the member this many minutes before it runs out (0 = no
# reminder); raise an SOS for them this many minutes after it ran out with no BACK (0 = admins only).
SAFETY_TIMER_REMIND_MINS = _getenv_int("SAFETY_TIMER_REMIND_MINS", 10)
SAFETY_TIMER_SOS_AFTER_MINS = _getenv_int("SAFETY_TIMER_SOS_AFTER_MINS", 15)

# --- COMMUNITY STOCK (offer, request, reserve and hand over supplies over the mesh) ---
STOCK_ENABLED = _getenv_bool("STOCK_ENABLED", True)
# A reservation is held this long; then the item is available again.
STOCK_RESERVE_HOURS = max(1, _getenv_int("STOCK_RESERVE_HOURS", 4))
# How long an offer is listed when the member does not say (they can give e.g. 8h, 2d, tonight).
STOCK_OFFER_HOURS = max(1, _getenv_int("STOCK_OFFER_HOURS", 24))
# How long a request ("need") stays open when the member does not say.
STOCK_NEED_HOURS = max(1, _getenv_int("STOCK_NEED_HOURS", 72))
# Borrowed items are due back this many days after pickup.
STOCK_BORROW_DAYS = max(1, _getenv_int("STOCK_BORROW_DAYS", 7))
# Stock mode (after sending STOCK) ends after this many idle minutes.
STOCK_MODE_TIMEOUT_MINUTES = max(1, _getenv_int("STOCK_MODE_TIMEOUT_MINUTES", 10))
# Finished stock listings (handed over, returned, fulfilled, expired, removed, lost) and their history
# are deleted this many days after they finished, so the database and its backups stay small. 0 keeps them.
STOCK_HISTORY_DAYS = max(0, _getenv_int("STOCK_HISTORY_DAYS", 90))
# Words that may not be offered or requested (comma-separated, e.g. "firearm, ammunition").
STOCK_RESTRICTED_WORDS = [w.strip().lower() for w in (os.getenv("STOCK_RESTRICTED_WORDS", "") or "").split(",") if w.strip()]

# --- RADIO RECEIVE CHECK ---
# If the gateway has heard nothing from any other radio for this many hours, it sends an
# invisible test ping to up to 2 subscribers' radios; if none answers within 10 minutes,
# admins are told the radio may be deaf (antenna or radio fault). 0 disables.
RADIO_SILENT_PROBE_HOURS = _getenv_int("RADIO_SILENT_PROBE_HOURS", 2)

# Reboot the gateway radio once after the computer starts (1 = on, 0 = off). When the computer
# is powered off and on, the USB radio cold-starts with it; afterwards other radios' delivery
# confirmations were seen failing until the radio was rebooted. Costs about 30 s at startup.
RADIO_REBOOT_AFTER_BOOT = _getenv_int("RADIO_REBOOT_AFTER_BOOT", 1)

# Join kit for new users (written by the dispatcher, shown in MAP > Join Kit).
JOIN_KIT_FILE = os.path.join(DATA_DIR, "join_kit.json")
JOIN_QR_FILE = os.path.join(DATA_DIR, "join_qr.svg")

# Result of the last email send/receive attempts (written by email_processor.py).
EMAIL_STATUS_FILE = os.path.join(DATA_DIR, "email_status.json")
