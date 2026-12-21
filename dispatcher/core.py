import json
import logging
import os
import re
import shutil
import threading
import time
from collections import deque
from datetime import datetime
from queue import Empty, Queue

import pytz
from meshtastic.protobuf import config_pb2
from meshtastic.serial_interface import SerialInterface

# How long the meshtastic library waits for the radio's answers (config at connect, ACKs).
# meshtastic 2.7.11 raised its default from 20 s to 300 s; keep 20 s so a stuck radio
# fails fast and the service restarts, as before.
RADIO_WAIT_SECONDS = 20
from pubsub import pub
from tzlocal import get_localzone_name

import gb_db
import gb_locks
import settings

# --- CONSTANTS ---
EXTREME_FORECAST_FLAGS = [
    ("tornado", "\U0001F32A\ufe0f"), ("blizzard", "\U0001F328\ufe0f"), ("whiteout", "\U0001F328\ufe0f"), ("hurricane", "\U0001F300"),
    ("heat index", "\U0001F525"), ("scorching", "\U0001F525"), ("cold", "\u2744\ufe0f"), ("frigid", "\U0001F976"),
    ("wind chill", "\U0001F976"), ("snow", "\u2744\ufe0f"), ("storm", "\u26c8\ufe0f"), ("thunderstorm", "\u26c8\ufe0f"),
    ("wind", "\U0001F32C\ufe0f"), ("fog", "\U0001F32B\ufe0f"), ("hail", "\U0001F328\ufe0f"), ("ice", "\U0001F9CA"), ("freeze", "\U0001F9CA"),
    ("flood", "\U0001F30A"), ("lightning", "\u26a1"), ("smoke", "\U0001F32B\ufe0f"), ("dust", "\U0001F32A\ufe0f"), ("drizzle", "\U0001F327\ufe0f")
]
NWS_ALERT_EMOJIS = [
    ("heat", "\U0001F525"), ("hot", "\U0001F525"), ("tornado", "\U0001F32A\ufe0f"), ("flood", "\U0001F30A"), ("thunderstorm", "\u26c8\ufe0f"),
    ("winter", "\u2744\ufe0f"), ("snow", "\u2744\ufe0f"), ("blizzard", "\u2744\ufe0f"), ("ice", "\U0001F9CA"), ("freeze", "\U0001F9CA"),
    ("wind", "\U0001F32C\ufe0f"), ("fog", "\U0001F32B\ufe0f"), ("air quality", "\U0001F637"), ("smoke", "\U0001F32B\ufe0f"), ("dust", "\U0001F32C\ufe0f"),
    ("special weather statement", "\u26a0\ufe0f"),
]
PREFIX_WEATHER = "\u2601\ufe0f"
PREFIX_FORECAST = "\U0001f52e"
PREFIX_ALERT = "\u26a1"
PREFIX_BOT_RESPONSE = "\U0001f916"
PREFIX_SCHEDULED = "\U0001F4C5"
PREFIX_EMAIL = "\U0001F4E7"
PREFIX_SOS = "\U0001F6A8"

BOT_MESSAGE_PREFIXES = (
    PREFIX_WEATHER, PREFIX_FORECAST, PREFIX_ALERT,
    PREFIX_BOT_RESPONSE, PREFIX_SCHEDULED, PREFIX_EMAIL, PREFIX_SOS
)

MAX_LOG_ENTRIES = 200
COMMAND_COOLDOWN_SECONDS = max(0.0, float(getattr(settings, "COMMAND_COOLDOWN_SECONDS", 1.0)))
COMMAND_BURST_LIMIT = getattr(settings, "COMMAND_BURST_LIMIT", 8)
COMMAND_BURST_WINDOW_SECONDS = getattr(settings, "COMMAND_BURST_WINDOW_SECONDS", 30)
COMMAND_QUEUE_WAIT_WARN_MS = max(1, int(getattr(settings, "COMMAND_QUEUE_WAIT_WARN_MS", 1500)))
COMMAND_HANDLER_WARN_MS = max(1, int(getattr(settings, "COMMAND_HANDLER_WARN_MS", 2500)))
SEND_QUEUE_WAIT_WARN_MS = max(1, int(getattr(settings, "SEND_QUEUE_WAIT_WARN_MS", 3000)))
SEND_EXEC_WARN_MS = max(1, int(getattr(settings, "SEND_EXEC_WARN_MS", 2000)))
SOS_COMMANDS = ("SOSP", "SOSF", "SOSM", "SOS")
CLEAR_COMMANDS = {"CLEAR", "CANCEL", "SAFE"}
ACK_COMMANDS = {"ACK"}
RESPONDING_COMMANDS = {"RESPONDING"}
CHECKIN_RESPONSES = {"Y", "YES", "OK"}
SAFETY_TIMER_COMMANDS = {"TIMER", "BACK"}   # a late BACK must never be delayed: it stops an SOS
# An SOS code followed by a non-letter (space, punctuation, digit) or end of text:
# matches "SOS", "sosm help", "SOS: fire", but not words like "Sosa".
_SOS_PATTERN = re.compile(r"^\s*(SOSP|SOSF|SOSM|SOS)(?![A-Z])", re.IGNORECASE)
_FIRST_WORD_PATTERN = re.compile(r"^\s*([A-Za-z?]+)")


def match_sos_command(text):
    """Return the SOS code ('SOS', 'SOSM', ...) if text is an SOS, else None."""
    match = _SOS_PATTERN.match(str(text or ""))
    return match.group(1).upper() if match else None


def first_command_word(text):
    """First word of a message, upper-cased, without trailing punctuation ('ok.' -> 'OK')."""
    match = _FIRST_WORD_PATTERN.match(str(text or ""))
    return match.group(1).upper() if match else ""


def is_urgent_command(text):
    """Safety-critical messages: never rate-limited and never rerouted to tag channels."""
    if match_sos_command(text):
        return True
    word = first_command_word(text)
    return (word in CLEAR_COMMANDS or word in ACK_COMMANDS or word in RESPONDING_COMMANDS or word in CHECKIN_RESPONSES
            or word in SAFETY_TIMER_COMMANDS)


# --- GLOBAL VARIABLES & SETUP ---
logging.basicConfig(level=getattr(logging, settings.LOG_LEVEL, "INFO"), format="%(asctime)s [%(levelname)s] %(message)s")
local_tz = pytz.timezone(get_localzone_name())
iface = None
subscribers = {}
subscribers_lock = threading.Lock()
subscribers_mtime = None
dispatcher_state_lock = threading.Lock()
dispatcher_state = {}
log_lock = threading.Lock()
dm_queue_lock = threading.Lock()
node_last_heard_cache = {}
CHANNEL0_LOG_FILE = getattr(settings, "CHANNEL0_LOG_FILE", "/opt/GuardianBridge/data/channel0_log.json")
node_last_heard_cache_lock = threading.Lock()
node_statuses_lock = threading.Lock()
user_last_command_time_lock = threading.Lock()
gateway_node_id = None
user_last_command_time = {}
user_command_history_lock = threading.Lock()
user_command_history = {}
user_interaction_state = {}
user_interaction_state_lock = threading.Lock()
broadcasted_alert_headlines = set()
# When each alert headline last went out (new-alert send or reminder), epoch seconds.
# Guarded by broadcasted_alert_lock; saved in dispatcher_state["alert_sent_at"].
alert_sent_at = {}
# Which source each sent headline came from (NWS, NOAA Weather Radio, FEMA): while one source
# cannot be read only its headlines are kept. Guarded by broadcasted_alert_lock; saved in
# dispatcher_state["alert_sent_source"] (older states have none: treated as NWS).
alert_sent_source = {}
# Reports recorded as sent only because they match an original broadcast from another source:
# headline -> that original's headline. Guarded by broadcasted_alert_lock; saved in
# dispatcher_state["alert_duplicate_of"]. A report is held back only against an original, never
# against another duplicate (no chains: each duplicate is within the match window of a real send).
alert_duplicate_of = {}
# Members who sent SUPPRESS: no reminders of that alert for them. headline -> {"event": str,
# "nodes": set of node ids}. Guarded by broadcasted_alert_lock; saved in
# dispatcher_state["alert_suppressed"]. Dropped when the alert is no longer active.
alert_suppressed = {}
broadcasted_alert_lock = threading.Lock()


def restore_alert_suppressed():
    """Load SUPPRESS choices saved before a restart (caller holds broadcasted_alert_lock)."""
    alert_suppressed.clear()
    saved = dispatcher_state.get("alert_suppressed")
    if not isinstance(saved, dict):
        return
    for headline, entry in saved.items():
        if isinstance(entry, dict) and isinstance(entry.get("nodes"), list) and entry["nodes"]:
            alert_suppressed[str(headline)] = {
                "event": str(entry.get("event") or ""),
                "nodes": {str(n) for n in entry["nodes"]},
            }
sos_log_lock = threading.RLock()
# Serialize incident closure with the final validity check and radio submission.
mesh_scope_lock = threading.RLock()
# Node IDs with an active SOS (memory cache so position packets can be checked without DB access).
active_sos_nodes = set()
active_sos_nodes_lock = threading.Lock()
# Node IDs with queued undelivered DMs, and when we last retried each.
pending_dm_nodes = set()
pending_dm_lock = threading.Lock()
last_dm_retry_time = {}
# ACK/NAK results from the radio, handed off from the radio reader thread.
delivery_events = Queue()
delivery_stats_lock = threading.Lock()
delivery_stats = {"delivered": 0, "implicit": 0, "failed": 0}
process_start_ts = int(time.time())
# Liveness timing uses time.monotonic(): it never jumps when the wall clock is corrected (a
# computer without a clock battery that boots offline and later reaches a time server).
process_start_mono = time.monotonic()
runtime_error_lock = threading.Lock()
runtime_last_error = None

# --- Message Sending Queue ---
send_queue = Queue()
send_priority_queue = Queue()
command_queue = Queue()
# Incoming packets that need the database (routing, chat log, DM retries, SOS positions),
# handed off by the radio reader thread so it never waits on the database.
inbound_queue = Queue()
# Node records the radio no longer knows (its node list holds ~100 nodes; a replaced radio
# knows none) are kept, with their last position and last-heard time, for this long.
NODE_STATUS_RETENTION_DAYS = 30
MIN_SEND_INTERVAL_SECONDS = max(0.1, float(getattr(settings, "MIN_SEND_INTERVAL_SECONDS", 0.6)))
# The radio's LoRa settings (spreading factor, bandwidth kHz, coding rate), read at connect,
# used to pace sends by airtime. None (no radio, e.g. tests): pace by MIN_SEND_INTERVAL only.
lora_params = None
lora_preset_name = None
# Set by the radio thread when the direct message the sender is waiting on is confirmed
# (or refused), so the next message goes out as soon as the channel is free again.
delivery_wait_lock = threading.Lock()
delivery_wait_seq = 0
delivery_wait_event = threading.Event()
# Held while writing to the radio, so a settings change from MAP (dispatcher/radio.py) never
# interleaves with a message being sent.
radio_io_lock = threading.RLock()
latency_metrics_lock = threading.Lock()

# Time the sender spends deliberately waiting for the radio channel to clear (delivery pacing).
# A message queued behind a long one waits for that on purpose; only the rest of its wait is
# "unexpected" and counts toward the send_queue_wait_high warning.
_pacing_lock = threading.Lock()
_paced_total = 0.0
_pacing_since = None


def pacing_started():
    global _pacing_since
    with _pacing_lock:
        _pacing_since = time.monotonic()


def pacing_finished():
    global _paced_total, _pacing_since
    with _pacing_lock:
        if _pacing_since is not None:
            _paced_total += max(0.0, time.monotonic() - _pacing_since)
        _pacing_since = None


def paced_seconds():
    """Total deliberate pacing so far, including a wait in progress."""
    with _pacing_lock:
        return _paced_total + (max(0.0, time.monotonic() - _pacing_since) if _pacing_since is not None else 0.0)


# The warning needs this many samples: one long wait (e.g. right after a restart) is not a trend.
SEND_QUEUE_WAIT_MIN_SAMPLES = 5
latency_metrics = {
    "command_queue_wait_ms": deque(maxlen=256),
    "command_handler_ms": deque(maxlen=256),
    "send_queue_wait_ms": deque(maxlen=256),
    "send_exec_ms": deque(maxlen=256),
}

# --- UTILITY FUNCTIONS ---
def file_lock(lock_file_path):
    """Exclusive lock for a short critical section (gb_locks: released even if the process dies)."""
    return gb_locks.file_lock(lock_file_path)


def update_subscriber(node_id, mutator):
    """Change one subscriber using the latest DB copy, then refresh the in-memory cache.

    Never rewrites other subscribers, so edits made in map.php/mop.php are not lost.
    `mutator(current_dict_or_None)` returns the new dict, or None to delete.
    """
    with subscribers_lock:
        result = gb_db.modify_subscriber(node_id, mutator)
        if result is None:
            subscribers.pop(node_id, None)
        else:
            subscribers[node_id] = result
        return result


def reload_subscribers(force=False):
    global subscribers_mtime
    latest_mtime = gb_db.get_subscribers_revision()
    if not force and subscribers_mtime is not None and latest_mtime == subscribers_mtime:
        logging.debug(f"Subscribers reload skipped (mtime unchanged: {latest_mtime}).")
        return False

    with subscribers_lock:
        previous_count = len(subscribers)
        new_subscribers_data = gb_db.load_subscribers_dict() or {}
        subscribers.clear()
        subscribers.update(new_subscribers_data)
        subscribers_mtime = latest_mtime
        current_count = len(subscribers)
        if current_count != previous_count:
            logging.info(f"Subscribers reloaded successfully. Total: {current_count}.")
        else:
            logging.debug(f"Subscribers reload completed. Total unchanged: {current_count}.")
        return True


def load_json(path):
    if not os.path.exists(path):
        return None
    for _ in range(3):
        try:
            with open(path, "r") as f:
                return json.load(f)
        except json.JSONDecodeError:
            time.sleep(0.05)
            continue
        except Exception as e:
            logging.error(f"Error loading JSON from {path}: {e}")
            return None
    logging.error(f"Error loading JSON from {path}: invalid JSON after retries")
    return None


def save_json(path, data, durable=False):
    try:
        temp_filepath = path + ".tmp"
        with open(temp_filepath, "w") as f:
            json.dump(data, f, indent=2)
            if durable:
                f.flush()
                os.fsync(f.fileno())
        os.replace(temp_filepath, path)
        if durable:
            directory = os.open(os.path.dirname(os.path.abspath(path)), os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        return True
    except Exception as e:
        logging.error(f"Error saving JSON to {path}: {e}")
        return False


def enqueue_command(sender, text, enqueued_at=None):
    queued_at = float(enqueued_at if enqueued_at is not None else time.time())
    command_queue.put((sender, text, queued_at))


# --- liveness (watchdog) ---------------------------------------------------------------
# Each worker records a heartbeat whenever its loop turns, busy or idle. The main loop
# pings systemd's watchdog only while every heartbeat is fresh, so a hung worker or a
# hung main loop gets the dispatcher restarted.
WORKER_STALE_SECONDS = 600
_heartbeats = {}
_heartbeat_limits = {}
last_radio_rx_ts = None    # wall clock, for display and the radio-change undo window
last_radio_rx_mono = None  # monotonic, for the "radio hears nothing" check


def beat(name, stale_after=None):
    _heartbeats[name] = time.monotonic()
    if stale_after is not None:
        _heartbeat_limits[name] = stale_after


def stale_workers(now=None):
    """Workers whose heartbeat is too old. now: a time.monotonic() value (default: now)."""
    now = now or time.monotonic()
    return sorted(
        name
        for name, ts in list(_heartbeats.items())
        if now - ts > _heartbeat_limits.get(name, WORKER_STALE_SECONDS)
    )


def sd_notify(message):
    """Send a message to systemd (no-op when not run by systemd with NotifyAccess)."""
    address = os.environ.get("NOTIFY_SOCKET")
    if not address:
        return False
    if address.startswith("@"):
        address = "\0" + address[1:]
    import socket

    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.connect(address)
            sock.sendall(message.encode())
        return True
    except OSError as e:
        logging.error(f"Could not notify systemd ({message}): {e}")
        return False


def wait_for_firmware_update(max_wait_seconds=50 * 60, poll_seconds=5):
    """Do not open the radio's port while the firmware updater is using it (MAP Radio tab)."""
    from . import firmware

    deadline = time.time() + max_wait_seconds
    logged = False
    while firmware.update_in_progress() and time.time() < deadline:
        if not logged:
            logging.warning("Radio firmware update in progress; waiting before connecting to the radio.")
            logged = True
        sd_notify("WATCHDOG=1")
        time.sleep(poll_seconds)


def note_radio_rx(ts=None):
    """Our radio received something (any packet from another node, or an ACK)."""
    global last_radio_rx_ts, last_radio_rx_mono
    last_radio_rx_ts = ts or time.time()
    last_radio_rx_mono = time.monotonic()


def dequeue_send_job(idle_timeout_seconds=0.25):
    while True:
        beat("sender")
        try:
            return send_priority_queue.get_nowait()
        except Empty:
            pass
        try:
            return send_queue.get(timeout=max(0.05, float(idle_timeout_seconds)))
        except Empty:
            continue


def record_latency_sample(metric_name, value_ms):
    try:
        sample = float(value_ms)
    except (TypeError, ValueError):
        return
    if sample < 0:
        return
    with latency_metrics_lock:
        bucket = latency_metrics.get(metric_name)
        if bucket is not None:
            bucket.append(sample)


def _summarize_latency(samples):
    count = len(samples)
    if count <= 0:
        return {"count": 0, "avg_ms": None, "p95_ms": None, "max_ms": None}
    ordered = sorted(samples)
    p95_index = max(0, min(count - 1, int((count - 1) * 0.95)))
    avg_ms = sum(ordered) / count
    return {
        "count": count,
        "avg_ms": round(avg_ms, 1),
        "p95_ms": round(ordered[p95_index], 1),
        "max_ms": round(ordered[-1], 1),
    }


def get_latency_metric_snapshots():
    with latency_metrics_lock:
        snapshots = {name: list(values) for name, values in latency_metrics.items()}
    return {name: _summarize_latency(values) for name, values in snapshots.items()}


def get_formatted_timestamp():
    return datetime.now(local_tz).strftime("%H:%M %m/%d")


def get_log_timestamp():
    return datetime.now(local_tz).strftime("%H:%M %m/%d")


def log_channel_message(sender_id, text, is_dm=False):
    with log_lock:
        new_entry = {
            "from": sender_id,
            "timestamp": get_log_timestamp(),
            "text": text,
            "is_dm": is_dm,
        }
        gb_db.append_chat_log(new_entry, max_entries=MAX_LOG_ENTRIES)
        logging.debug(f"Logged message from {sender_id} (DM: {is_dm})")


def _node_role_name(node):
    """The node's device role as the radio library reports it (node["user"]["role"]).

    The library gives the enum name ("ROUTER"); a node on the default role sends none, so
    it is CLIENT. A number (older libraries) is converted.
    """
    role = ((node or {}).get("user") or {}).get("role")
    if role is None or role == "":
        return "CLIENT"
    if isinstance(role, int):
        try:
            return config_pb2.Config.DeviceConfig.Role.Name(role)
        except ValueError:
            return "UNKNOWN"
    return str(role)


def _node_position(node):
    """(lat, lon) from the radio library's node entry (node["position"]), or (None, None)."""
    position = (node or {}).get("position") or {}
    lat, lon = position.get("latitude"), position.get("longitude")
    if not isinstance(lat, (int, float)) or not isinstance(lon, (int, float)):
        return None, None
    if lat == 0 and lon == 0:
        return None, None  # "no fix" on some firmware
    return lat, lon


def update_node_statuses(now=None):
    if not iface:
        return

    with node_statuses_lock:
        existing_statuses = gb_db.load_node_statuses_dict() or {}

        # A copy: the radio's reader thread adds nodes to this dict while we work.
        radio_nodes = dict(iface.nodes or {})
        known_node_ids = set(radio_nodes)
        with node_last_heard_cache_lock:
            known_node_ids.update(set(node_last_heard_cache.keys()))

        desired_statuses = {}
        for node_id in known_node_ids:
            if node_id == gateway_node_id:
                continue

            node = radio_nodes.get(node_id)

            existing_node_data = existing_statuses.get(node_id, {})
            current_sos_status = existing_node_data.get("sos")
            current_active_tag = existing_node_data.get("active_tag_channel")
            last_known_lat = existing_node_data.get("latitude")
            last_known_lon = existing_node_data.get("longitude")

            if node:
                role_name = _node_role_name(node)
                snr, hops_away, lib_last_heard = node.get("snr"), node.get("hopsAway"), node.get("lastHeard")
                lat, lon = _node_position(node)
            else:
                role_name, snr, hops_away, lib_last_heard, lat, lon = "UNKNOWN", None, None, None, None, None

            with node_last_heard_cache_lock:
                cached_heard = node_last_heard_cache.get(node_id)
            # Include the stored value so last-heard never goes backwards (after a restart the
            # in-memory cache is empty and the radio's own record can be older).
            stored_heard = existing_node_data.get("lastHeard")
            heard_values = [v for v in (cached_heard, lib_last_heard, stored_heard) if isinstance(v, (int, float))]
            last_heard_ts = max(heard_values) if heard_values else None

            node_status = {
                "role": role_name,
                "lastHeard": last_heard_ts,
                "snr": snr,
                "hopsAway": hops_away,
                "latitude": lat if lat is not None else last_known_lat,
                "longitude": lon if lon is not None else last_known_lon,
            }
            if current_sos_status:
                node_status["sos"] = current_sos_status
            if current_active_tag:
                node_status["active_tag_channel"] = current_active_tag
            desired_statuses[node_id] = node_status

        if gateway_node_id and gateway_node_id in radio_nodes:
            my_node = radio_nodes[gateway_node_id]
            my_role_name = _node_role_name(my_node)
            my_lat, my_lon = _node_position(my_node)
            existing_gateway = existing_statuses.get(gateway_node_id, {})
            # The gateway never hears itself, so the radio's record of it goes stale: while the
            # radio is connected, it counts as heard now. Refreshed every 5 minutes, not on every
            # pass, so the stored row is not rewritten each time.
            gateway_last_heard = existing_gateway.get("lastHeard")
            if not isinstance(gateway_last_heard, (int, float)) or time.time() - gateway_last_heard >= 300:
                gateway_last_heard = time.time()
            desired_statuses[gateway_node_id] = {
                "role": my_role_name,
                "lastHeard": gateway_last_heard,
                "snr": "N/A",
                "hopsAway": 0,
                "latitude": my_lat if my_lat is not None else existing_gateway.get("latitude"),
                "longitude": my_lon if my_lon is not None else existing_gateway.get("longitude"),
            }

        desired_ids = set(desired_statuses.keys())
        existing_ids = set(existing_statuses.keys())
        upsert_count = 0
        for node_id, status in desired_statuses.items():
            if existing_statuses.get(node_id) != status:
                gb_db.upsert_node_status(node_id, status)
                upsert_count += 1

        delete_count = 0
        cutoff = time.time() - NODE_STATUS_RETENTION_DAYS * 86400
        for stale_node_id in (existing_ids - desired_ids):
            # Not in the radio's node list: keep the stored record (position, last heard, SOS,
            # tag channel) unless the node has not been heard for NODE_STATUS_RETENTION_DAYS.
            data = existing_statuses.get(stale_node_id) or {}
            if data.get("sos") or data.get("active_tag_channel"):
                continue
            heard = data.get("lastHeard")
            if isinstance(heard, (int, float)) and heard >= cutoff:
                continue
            gb_db.delete_node_status(stale_node_id)
            delete_count += 1

        logging.debug(
            f"Updated node statuses: total={len(desired_statuses)} upserted={upsert_count} deleted={delete_count}."
        )


def update_dispatcher_status(now=None):
    def _safe_file_size(path):
        try:
            return os.path.getsize(path)
        except OSError:
            return 0

    def _safe_qsize(queue_obj):
        try:
            return int(queue_obj.qsize())
        except Exception:
            return 0

    db_size = _safe_file_size(settings.DB_PATH)
    wal_size = _safe_file_size(settings.DB_PATH + "-wal")
    shm_size = _safe_file_size(settings.DB_PATH + "-shm")
    command_job_backlog_count = gb_db.count_command_jobs(statuses=("queued", "running"))
    command_job_oldest_age = gb_db.oldest_command_job_age(statuses=("queued", "running"))
    command_backlog_count = command_job_backlog_count
    oldest_command_age = command_job_oldest_age
    send_queue_depth = _safe_qsize(send_queue)
    send_priority_queue_depth = _safe_qsize(send_priority_queue)
    command_queue_depth = _safe_qsize(command_queue)
    dead_letter_count = gb_db.count_command_dead_letters()
    latency = get_latency_metric_snapshots()
    command_wait_stats = latency.get("command_queue_wait_ms", {})
    command_handler_stats = latency.get("command_handler_ms", {})
    send_wait_stats = latency.get("send_queue_wait_ms", {})
    send_exec_stats = latency.get("send_exec_ms", {})
    subscribers_count = gb_db.count_subscribers()
    active_sos_count = gb_db.count_active_sos_logs()

    dispatcher_state_age = None
    if os.path.exists(settings.DISPATCHER_STATE_FILE):
        try:
            dispatcher_state_age = int(time.time() - os.path.getmtime(settings.DISPATCHER_STATE_FILE))
        except OSError:
            dispatcher_state_age = None

    with runtime_error_lock:
        last_error = dict(runtime_last_error) if isinstance(runtime_last_error, dict) else None

    alerts = []
    if iface is None or check_radio_health(iface) is not None:
        alerts.append(
            {
                "level": "critical",
                "code": "radio_disconnected",
                "message": "Meshtastic radio interface is disconnected.",
            }
        )
    if command_backlog_count >= 100:
        alerts.append(
            {
                "level": "critical",
                "code": "command_backlog_high",
                "message": f"Command backlog is high ({command_backlog_count} items).",
            }
        )
    elif command_backlog_count >= 20:
        alerts.append(
            {
                "level": "warn",
                "code": "command_backlog_elevated",
                "message": f"Command backlog elevated ({command_backlog_count} items).",
            }
        )
    if oldest_command_age is not None and oldest_command_age >= 300:
        alerts.append(
            {
                "level": "warn",
                "code": "command_backlog_oldest_stale",
                "message": f"Oldest queued command age is {oldest_command_age}s.",
            }
        )
    if dead_letter_count > 0:
        alerts.append(
            {
                "level": "warn",
                "code": "command_dead_letters_present",
                "message": f"{dead_letter_count} command(s) are in dead-letter state.",
            }
        )
    if send_queue_depth >= 60:
        alerts.append(
            {
                "level": "warn",
                "code": "send_queue_depth_high",
                "message": f"Send queue depth is {send_queue_depth}.",
            }
        )
    if send_priority_queue_depth >= 20:
        alerts.append(
            {
                "level": "warn",
                "code": "send_priority_queue_depth_high",
                "message": f"Priority send queue depth is {send_priority_queue_depth}.",
            }
        )
    if command_queue_depth >= 60:
        alerts.append(
            {
                "level": "warn",
                "code": "command_queue_depth_high",
                "message": f"Command worker queue depth is {command_queue_depth}.",
            }
        )
    if (command_wait_stats.get("p95_ms") or 0) >= COMMAND_QUEUE_WAIT_WARN_MS:
        alerts.append(
            {
                "level": "warn",
                "code": "command_queue_wait_high",
                "message": f"Command queue wait p95 is {command_wait_stats.get('p95_ms')}ms.",
            }
        )
    if (command_handler_stats.get("p95_ms") or 0) >= COMMAND_HANDLER_WARN_MS:
        alerts.append(
            {
                "level": "warn",
                "code": "command_handler_slow",
                "message": f"Command handler p95 is {command_handler_stats.get('p95_ms')}ms.",
            }
        )
    if (send_wait_stats.get("count") or 0) >= SEND_QUEUE_WAIT_MIN_SAMPLES and (send_wait_stats.get("p95_ms") or 0) >= SEND_QUEUE_WAIT_WARN_MS:
        alerts.append(
            {
                "level": "warn",
                "code": "send_queue_wait_high",
                "message": (
                    "Outgoing messages waited longer than expected before sending: "
                    f"{(send_wait_stats.get('p95_ms') or 0) / 1000:.1f} s for the slowest 5% "
                    f"(last {send_wait_stats.get('count')} messages), not counting normal radio pacing."
                ),
            }
        )
    if (send_exec_stats.get("p95_ms") or 0) >= SEND_EXEC_WARN_MS:
        alerts.append(
            {
                "level": "warn",
                "code": "send_exec_slow",
                "message": f"Send execution p95 is {send_exec_stats.get('p95_ms')}ms.",
            }
        )
    if isinstance(last_error, dict):
        last_error_msg = str(last_error.get("message") or "").strip()
        if last_error_msg:
            alerts.append(
                {
                    "level": "warn",
                    "code": "runtime_last_error",
                    "message": last_error_msg[:240],
                }
            )

    try:
        from . import clock

        clock_status = clock.status()
    except Exception as e:
        logging.error(f"Could not check the system clock: {e}")
        clock_status = {"suspect": False, "message": ""}
    if clock_status.get("suspect"):
        alerts.append({"level": "warn", "code": "clock_suspect", "message": clock_status["message"]})

    status_data = {
        "radio_connected": (iface is not None and check_radio_health(iface) is None),
        "clock": clock_status,
        "last_update": datetime.now(local_tz).isoformat(),
        "runtime": {
            "process_start_ts": process_start_ts,
            "last_error": last_error,
        },
        "alerts": alerts,
        "metrics": {
            "db_size_bytes": db_size,
            "db_wal_bytes": wal_size,
            "db_shm_bytes": shm_size,
            "db_total_bytes": db_size + wal_size + shm_size,
            "outgoing_email_queue": gb_db.count_outgoing_emails(),
            "failed_dm_queue": gb_db.count_failed_dm_queue(),
            "subscribers_count": subscribers_count,
            "active_sos_count": active_sos_count,
            "dispatcher_state_age_seconds": dispatcher_state_age,
            "command_backlog_count": command_backlog_count,
            "command_oldest_age_seconds": oldest_command_age,
            "command_job_backlog_count": command_job_backlog_count,
            "command_job_oldest_age_seconds": command_job_oldest_age,
            "send_queue_depth": send_queue_depth,
            "send_priority_queue_depth": send_priority_queue_depth,
            "command_queue_depth": command_queue_depth,
            "command_dead_letter_count": dead_letter_count,
            "command_queue_wait_ms": command_wait_stats,
            "command_handler_ms": command_handler_stats,
            "send_queue_wait_ms": send_wait_stats,
            "send_exec_ms": send_exec_stats,
            "dm_delivery": get_delivery_stats(),
            "awaiting_ack": _safe_ack_count(),
        },
    }
    try:
        from .health import status_snapshot

        status_data["health"] = status_snapshot()
    except Exception as e:
        logging.debug(f"Health snapshot unavailable: {e}")
    save_json(settings.DISPATCHER_STATUS_FILE, status_data)


def _safe_ack_count():
    """A busy database must never stop the status file (and the heartbeat in it) being written."""
    try:
        return gb_db.mesh_ack_count()
    except Exception as e:
        logging.warning(f"Could not count messages awaiting ACK: {e}")
        return None


def record_delivery_result(result, count=1):
    with delivery_stats_lock:
        delivery_stats[result] = delivery_stats.get(result, 0) + count


def get_delivery_stats():
    with delivery_stats_lock:
        return dict(delivery_stats)


def refresh_active_sos_nodes():
    nodes = {entry.get("node_id") for entry in (gb_db.load_active_sos_logs() or []) if entry.get("node_id")}
    with active_sos_nodes_lock:
        active_sos_nodes.clear()
        active_sos_nodes.update(nodes)
    return nodes


def record_runtime_error(source: str, message: str) -> None:
    source_clean = str(source or "").strip() or "unknown"
    message_clean = str(message or "").strip() or "unknown error"
    with runtime_error_lock:
        global runtime_last_error
        runtime_last_error = {
            "timestamp": datetime.now(local_tz).isoformat(),
            "source": source_clean,
            "message": message_clean,
        }


def clear_runtime_error(source_prefix: str | None = None) -> None:
    prefix = str(source_prefix or "").strip()
    with runtime_error_lock:
        global runtime_last_error
        if not isinstance(runtime_last_error, dict):
            return
        if prefix:
            source = str(runtime_last_error.get("source") or "")
            if not source.startswith(prefix):
                return
        runtime_last_error = None


def run_auto_db_backup(now=None):
    interval_hours = max(0, int(getattr(settings, "AUTO_BACKUP_INTERVAL_HOURS", 6)))
    if interval_hours <= 0:
        logging.debug("Automatic DB backups are disabled (AUTO_BACKUP_INTERVAL_HOURS <= 0).")
        return

    base_dir = getattr(settings, "BASE_DIR", "/opt/GuardianBridge")
    output_dir = getattr(settings, "AUTO_BACKUP_DIR", os.path.join(base_dir, "AutoBackUp"))
    os.makedirs(output_dir, exist_ok=True)
    if not _room_for_backup(output_dir):
        return
    backup_path = gb_db.create_db_backup(output_dir)
    logging.info(f"Automatic DB backup completed. DB backup: {backup_path}")
    prune_auto_db_backups(output_dir, int(getattr(settings, "AUTO_BACKUP_KEEP", 56)),
                          max_bytes=int(getattr(settings, "AUTO_BACKUP_MAX_MB", 500)) * 1024 * 1024,
                          recent=int(getattr(settings, "AUTO_BACKUP_RECENT", 8)),
                          daily_days=int(getattr(settings, "AUTO_BACKUP_DAILY_DAYS", 14)))


# A backup must leave this much free space, so the live database can always still be written.
BACKUP_MIN_FREE_BYTES = 200 * 1024 * 1024


def _room_for_backup(output_dir):
    """False (and a warning) when a new backup would leave the disk nearly full."""
    try:
        need = os.path.getsize(settings.DB_PATH) + BACKUP_MIN_FREE_BYTES
        free = shutil.disk_usage(output_dir).free
    except OSError as e:
        logging.warning(f"Automatic DB backup: could not check free space ({e}); backing up anyway.")
        return True
    if free < need:
        logging.warning(f"Automatic DB backup skipped: only {free // (1024 * 1024)} MB free on the disk "
                        f"(a backup needs {need // (1024 * 1024)} MB to leave room for the live database).")
        return False
    return True


def prune_auto_db_backups(output_dir, keep, prefix="guardianbridge_db_", max_bytes=0,
                          recent=None, daily_days=None, now=None):
    """Delete old automatic backups. With `recent`/`daily_days` (the dispatcher's tiers): keep the
    newest `recent` files plus the newest file of each local day for `daily_days` days. Then at most
    `keep` files (0 = no count limit) and, when max_bytes > 0, no more than that many bytes in total.
    The newest backup is always kept."""
    tiered = recent is not None or daily_days is not None
    if not tiered and keep <= 0 and max_bytes <= 0:
        return 0
    try:
        backups = sorted(
            (
                os.path.join(output_dir, name)
                for name in os.listdir(output_dir)
                if name.startswith(prefix) and name.endswith(".db")
            ),
            key=os.path.getmtime,
            reverse=True,
        )
    except OSError as e:
        logging.warning(f"Could not list backups in {output_dir}: {e}")
        return 0
    if tiered:
        now_ts = time.time() if now is None else float(now)
        cutoff = now_ts - max(0, int(daily_days or 0)) * 86400
        wanted, days_seen = [], set()
        for index, path in enumerate(backups):  # newest first
            try:
                mtime = os.path.getmtime(path)
            except OSError:
                continue
            day = time.strftime("%Y-%m-%d", time.localtime(mtime))
            newest_of_day = day not in days_seen
            days_seen.add(day)
            if index < max(1, int(recent or 0)) or (newest_of_day and mtime >= cutoff):
                wanted.append(path)
    else:
        wanted = backups
    kept, total = [], 0
    for index, path in enumerate(wanted):  # newest first; stop at the first one over a limit
        try:
            size = os.path.getsize(path)
        except OSError:
            size = 0
        if index > 0 and ((keep > 0 and index >= keep) or (max_bytes > 0 and total + size > max_bytes)):
            break
        kept.append(path)
        total += size
    removed = 0
    for old_path in (p for p in backups if p not in kept):
        try:
            os.remove(old_path)
            removed += 1
            for sidecar in (old_path + "-wal", old_path + "-shm"):
                if os.path.exists(sidecar):
                    os.remove(sidecar)
        except OSError as e:
            logging.warning(f"Could not remove old backup {old_path}: {e}")
    if removed:
        logging.info(f"Removed {removed} old automatic DB backup(s); kept {len(kept)} ({total // (1024 * 1024)} MB).")
    return removed


def fatal_exit(reason, source="fatal"):
    """Exit with an error so systemd restarts the dispatcher, instead of running
    in a broken state while appearing healthy."""
    global iface
    logging.critical(f"{reason}. Exiting so systemd can restart the dispatcher.")
    try:
        from .health import record_exit_reason

        record_exit_reason(reason)
    except Exception:
        pass
    try:
        record_runtime_error(source, str(reason))
        iface = None
        update_dispatcher_status()
    except Exception:
        pass
    logging.shutdown()
    os._exit(3)


def fatal_radio_failure(reason):
    fatal_exit(f"Radio link lost ({reason})", source="radio:connection_lost")


def check_radio_health(interface):
    """Return a reason string if the radio link is dead, else None."""
    if interface is None:
        return "interface missing"
    rx_thread = getattr(interface, "_rxThread", None)
    if rx_thread is not None and not rx_thread.is_alive():
        return "serial reader thread stopped"
    connected = getattr(interface, "isConnected", None)
    if connected is not None and hasattr(connected, "is_set") and not connected.is_set():
        return "interface reports disconnected"
    return None


def on_connection_lost(interface=None, **kwargs):
    fatal_radio_failure("meshtastic.connection.lost")


def node_last_heard(node_id):
    """Newest time (epoch seconds) the node was heard: packet cache, radio node DB or stored status."""
    values = []
    with node_last_heard_cache_lock:
        values.append(node_last_heard_cache.get(node_id))
    interface = iface
    try:
        node = interface.nodes.get(node_id) if interface is not None and interface.nodes else None
        values.append((node or {}).get("lastHeard"))
    except Exception:
        pass
    try:
        values.append((gb_db.get_node_status(node_id) or {}).get("lastHeard"))
    except Exception:
        pass
    values = [float(v) for v in values if isinstance(v, (int, float)) and v > 0]
    return max(values) if values else None


def node_is_reachable(node_id, now_ts=None):
    """True if heard within SOS_RESPONDER_STALE_HOURS (always True when the check is disabled)."""
    hours = int(getattr(settings, "SOS_RESPONDER_STALE_HOURS", 6) or 0)
    if hours <= 0:
        return True
    heard = node_last_heard(node_id)
    if heard is None:
        return False
    return (now_ts or time.time()) - heard <= hours * 3600


RADIO_CONFIG_BACKUP_NAME = "radio_config_backup.json"


def export_radio_config(now=None):
    """Save the gateway radio's configuration (from memory, no radio traffic).

    The file is JSON, which is also valid YAML, so a replacement radio can be set up with
    `meshtastic --configure radio_config_backup.json`. It contains channel keys: kept 0600.
    """
    from google.protobuf.json_format import MessageToDict

    interface = iface
    if interface is None or getattr(interface, "localNode", None) is None:
        return None
    node = interface.localNode
    config = {
        "owner": interface.getLongName(),
        "owner_short": interface.getShortName(),
        "channel_url": node.getURL(),
        "config": MessageToDict(node.localConfig, preserving_proto_field_name=True),
        "module_config": MessageToDict(node.moduleConfig, preserving_proto_field_name=True),
    }
    position = ((interface.getMyNodeInfo() or {}).get("position") or {})
    if position.get("latitude") is not None and position.get("longitude") is not None:
        config["location"] = {"lat": position["latitude"], "lon": position["longitude"], "alt": position.get("altitude", 0)}
    if not config["config"]:
        logging.warning("Radio configuration not loaded yet; skipping radio config backup.")
        return None

    os.makedirs(settings.AUTO_BACKUP_DIR, exist_ok=True)
    path = os.path.join(settings.AUTO_BACKUP_DIR, RADIO_CONFIG_BACKUP_NAME)
    text = json.dumps(config, indent=2, sort_keys=True)
    try:
        with open(path) as f:
            if f.read() == text:
                # The six-hourly check succeeded even when the settings are identical.
                # Readiness uses this mtime to show when the spare-radio backup was last verified.
                os.utime(path, None)
                return path
    except OSError:
        pass
    tmp = f"{path}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    logging.info(f"Radio configuration backed up to {path}.")
    return path


def _write_private(path, data, mode=0o640):
    """Atomic write readable by the service and the web panel group only."""
    tmp = f"{path}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "wb" if isinstance(data, bytes) else "w") as f:
        f.write(data)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def export_join_kit(now=None):
    """Write what a new user needs to join: primary channel link (QR), gateway node, radio settings.

    Only the PRIMARY channel is included, so a printed kit never gives away secondary channels.
    """
    interface = iface
    node = getattr(interface, "localNode", None)
    if interface is None or node is None:
        return None
    try:
        from meshtastic.protobuf import config_pb2 as cfg

        lora = node.localConfig.lora
        region = cfg.Config.LoRaConfig.RegionCode.Name(lora.region)
        preset = cfg.Config.LoRaConfig.ModemPreset.Name(lora.modem_preset)
    except Exception:
        region = preset = "unknown"
    primary_name = ""
    try:
        for channel in node.channels or []:
            if channel.role == 1:  # PRIMARY
                primary_name = channel.settings.name
                break
    except Exception:
        pass
    url = node.getURL(includeAll=False)
    kit = {
        "gateway_node_id": gateway_node_id,
        "gateway_long_name": interface.getLongName(),
        "gateway_short_name": interface.getShortName(),
        "channel_name": primary_name or f"(default, {preset.replace('_', ' ').title()})",
        "channel_url": url,
        "region": region,
        "modem_preset": preset,
        "generated_at": datetime.now(local_tz).isoformat(),
    }
    text = json.dumps(kit, indent=2)
    try:
        with open(settings.JOIN_KIT_FILE) as f:
            unchanged = f.read().split('"generated_at"')[0] == text.split('"generated_at"')[0]
    except OSError:
        unchanged = False
    if unchanged and os.path.exists(settings.JOIN_QR_FILE):
        return settings.JOIN_KIT_FILE
    _write_private(settings.JOIN_KIT_FILE, text)
    try:
        import io

        import pyqrcode

        buf = io.BytesIO()
        pyqrcode.create(url, error="M").svg(buf, scale=6, module_color="#000", background="#fff")
        _write_private(settings.JOIN_QR_FILE, buf.getvalue())
    except Exception as e:
        logging.error(f"Could not create join QR code: {e}")
    logging.info("Join kit updated.")
    return settings.JOIN_KIT_FILE


def detect_lora_params(interface):
    """Read the radio's modem settings for airtime pacing. Falls back to LONG_FAST."""
    global lora_params, lora_preset_name
    from . import airtime

    name, params = None, None
    try:
        from meshtastic.protobuf import config_pb2 as cfg

        lora = interface.localNode.localConfig.lora
        if getattr(lora, "use_preset", True):
            name = cfg.Config.LoRaConfig.ModemPreset.Name(lora.modem_preset)
            params = airtime.PRESETS.get(name)
        elif lora.spread_factor and lora.bandwidth and lora.coding_rate:
            name = f"custom SF{lora.spread_factor}/{lora.bandwidth}kHz/4:{lora.coding_rate}"
            params = (int(lora.spread_factor), float(lora.bandwidth), int(lora.coding_rate))
    except Exception as e:
        logging.warning(f"Could not read the radio's modem settings: {e}")
    if params is None:
        name = name or "unknown"
        params = airtime.PRESETS[airtime.DEFAULT_PRESET]
        logging.warning(f"Modem preset {name}: pacing sends as {airtime.DEFAULT_PRESET}.")
    lora_params, lora_preset_name = params, name
    logging.info(
        f"Modem {name}: a full text packet takes about {airtime.packet_seconds(200, params):.1f}s on air; "
        "sends are paced to match."
    )
    return params


def export_radio_backups(now=None):
    """Periodic: radio configuration backup and the join kit (both read from memory)."""
    from .radio import settings_check_pending

    if settings_check_pending():
        # Just after a firmware update the settings are not checked yet: keep the last good backup.
        logging.info("Radio backup skipped until the settings are checked after the firmware update.")
        return
    export_radio_config(now)
    try:
        export_join_kit(now)
    except Exception as e:
        logging.error(f"Could not update join kit: {e}", exc_info=True)


def run_periodic_task(target_func, interval_seconds, name):
    if interval_seconds <= 0:
        logging.error(f"Invalid interval for periodic task '{name}': {interval_seconds}. Task will not start.")
        return
    logging.info(f"Starting periodic task '{name}' with interval of {interval_seconds} seconds.")
    heartbeat = f"task:{name}"
    beat(heartbeat, stale_after=max(3 * interval_seconds, WORKER_STALE_SECONDS))
    while True:
        try:
            now = datetime.now(local_tz)
            target_func(now)
            clear_runtime_error(f"periodic:{name}")
        except Exception as e:
            logging.error(f"Error in periodic task '{name}': {e}", exc_info=True)
            record_runtime_error(f"periodic:{name}", str(e))
        beat(heartbeat)

        time.sleep(interval_seconds - (time.time() % interval_seconds))


def main():
    global iface, dispatcher_state, gateway_node_id
    from .commands import command_processor_worker, handle_temp_group_expiry, process_command_jobs
    from .messaging import (
        inbound_worker,
        load_pending_dm_nodes,
        on_meshtastic_message,
        process_delivery_events,
        prune_failed_dms,
        restore_journaled_messages,
        sender_thread_worker,
    )
    from .health import announce_startup, record_system_stop, run_health_monitor
    import signal as _signal

    try:   # a normal stop (systemctl, reboot) is noted, so the next start can say so
        _signal.signal(_signal.SIGTERM, record_system_stop)
    except ValueError:
        pass   # not the main thread (embedded use): keep the default
    from .welfare import run_welfare_tasks
    from .stock import run_stock_tasks
    from .safety_timer import run_safety_timers
    from .radio import run_radio_tasks
    from .sos import handle_active_sos_tasks
    from .weather import (
        handle_custom_broadcasts,
        handle_new_alert_broadcast,
        check_radio_alerts_file,
        handle_daily_forecasts,
        handle_nws_alert_broadcasts,
        handle_periodic_weather_broadcasts,
    )

    try:
        try:
            from . import clock

            clock.mark_startup()  # before anything is written: compare the clock with the last activity
        except Exception as e:
            logging.error(f"Could not check the system clock at startup: {e}")
        gb_db.ensure_db()
        port = getattr(settings, "MESHTASTIC_PORT", None)
        wait_for_firmware_update()
        logging.info(f"Connecting to Meshtastic radio on {port or 'auto-detected port'}...")
        iface = SerialInterface(devPath=port, timeout=RADIO_WAIT_SECONDS)
        logging.info("Waiting for Meshtastic interface to initialize...")
        time.sleep(2)
        node_num_int = iface.myInfo.my_node_num
        gateway_node_id = f"!{node_num_int:08x}"
        logging.info(f"Dispatcher started. Gateway Node ID: {gateway_node_id}")
        detect_lora_params(iface)
    except Exception as e:
        logging.critical(f"Failed to connect to Meshtastic device: {e}", exc_info=True)
        record_runtime_error("startup:meshtastic_connect", str(e))
        update_dispatcher_status()
        exit(1)

    try:
        from .radio import reboot_after_server_boot

        rebooting = reboot_after_server_boot()
    except Exception as e:
        logging.error(f"Could not reboot the radio after server start: {e}", exc_info=True)
        rebooting = False
    if rebooting:
        # Nothing has been sent yet; queued messages stay in the journal for the next start.
        try:
            from .health import record_exit_reason

            record_exit_reason("Radio rebooted once after the server started")
        except Exception:
            pass
        time.sleep(8)
        try:
            iface.close()
        except Exception:
            pass
        logging.shutdown()
        os._exit(3)  # systemd starts the dispatcher again (Restart=always)

    pub.subscribe(on_meshtastic_message, "meshtastic.receive")
    pub.subscribe(on_connection_lost, "meshtastic.connection.lost")

    reload_subscribers(force=True)
    dispatcher_state = load_json(settings.DISPATCHER_STATE_FILE) or {}
    sd_notify("READY=1")
    sd_notify("WATCHDOG=1")
    load_pending_dm_nodes()
    # Messages that were still waiting when the dispatcher last stopped go out first.
    restore_journaled_messages()
    try:
        active_nodes = refresh_active_sos_nodes()
        if active_nodes:
            logging.warning(f"{len(active_nodes)} SOS alert(s) still active from before restart: {sorted(active_nodes)}")
    except Exception as e:
        logging.error(f"Could not load active SOS list: {e}")

    # Restore which alerts were already sent so a restart/reboot does not repeat them.
    with broadcasted_alert_lock:
        broadcasted_alert_headlines.clear()
        broadcasted_alert_headlines.update(dispatcher_state.get("broadcasted_alert_headlines") or [])
        saved_times = dispatcher_state.get("alert_sent_at")
        alert_sent_at.clear()
        if isinstance(saved_times, dict):
            alert_sent_at.update({str(k): float(v) for k, v in saved_times.items() if isinstance(v, (int, float))})
        saved_sources = dispatcher_state.get("alert_sent_source")
        alert_sent_source.clear()
        if isinstance(saved_sources, dict):
            alert_sent_source.update({str(k): str(v) for k, v in saved_sources.items() if isinstance(v, str)})
        saved_duplicates = dispatcher_state.get("alert_duplicate_of")
        alert_duplicate_of.clear()
        if isinstance(saved_duplicates, dict):
            alert_duplicate_of.update({str(k): str(v) for k, v in saved_duplicates.items() if isinstance(v, str)})
        restore_alert_suppressed()
    logging.info(f"Restored {len(broadcasted_alert_headlines)} previously broadcast alert(s); sending any new ones...")
    handle_new_alert_broadcast()

    now = datetime.now(local_tz)
    logging.info("Performing initial broadcast of weather conditions...")
    handle_periodic_weather_broadcasts(now, initial_broadcast=True)
    logging.info("Initial broadcasts complete. Starting main loop.")

    sender_thread = threading.Thread(target=sender_thread_worker, daemon=True)
    sender_thread.start()

    try:
        announce_startup()
    except Exception as e:
        logging.error(f"Could not send startup notice: {e}", exc_info=True)

    command_processor_thread = threading.Thread(target=command_processor_worker, daemon=True)
    command_processor_thread.start()
    inbound_thread = threading.Thread(target=inbound_worker, name="inbound", daemon=True)
    inbound_thread.start()

    auto_backup_interval_seconds = max(0, int(getattr(settings, "AUTO_BACKUP_INTERVAL_HOURS", 6))) * 3600
    command_job_poll_seconds = max(0.1, float(getattr(settings, "COMMAND_JOB_POLL_SECONDS", 0.5)))
    command_job_batch_size = max(1, int(getattr(settings, "COMMAND_JOB_BATCH_SIZE", 20)))
    tasks = [
        threading.Thread(
            target=run_periodic_task,
            args=(lambda now: process_command_jobs(max_jobs=command_job_batch_size), command_job_poll_seconds, "process_command_jobs"),
            daemon=True,
        ),
        threading.Thread(target=run_periodic_task, args=(process_delivery_events, 2, "process_delivery_events"), daemon=True),
        threading.Thread(target=run_periodic_task, args=(update_node_statuses, 30, "update_node_statuses"), daemon=True),
        threading.Thread(target=run_periodic_task, args=(lambda now: reload_subscribers(force=False), 30, "reload_subscribers"), daemon=True),
        threading.Thread(target=run_periodic_task, args=(handle_temp_group_expiry, 3600, "handle_temp_group_expiry"), daemon=True),
        threading.Thread(target=run_periodic_task, args=(prune_failed_dms, 3600, "prune_failed_dms"), daemon=True),
        threading.Thread(
            target=run_periodic_task,
            args=(
                lambda now: gb_db.prune_command_receipts(
                    ttl_hours=max(1, int(getattr(settings, "COMMAND_RECEIPT_TTL_HOURS", 72))),
                    now_ts=int(now.timestamp()),
                ),
                3600,
                "prune_command_receipts",
            ),
            daemon=True,
        ),
        threading.Thread(
            target=run_periodic_task,
            args=(
                lambda now: gb_db.prune_command_jobs(
                    retention_hours=max(1, int(getattr(settings, "COMMAND_JOB_RETENTION_HOURS", 168))),
                    now_ts=int(now.timestamp()),
                ),
                3600,
                "prune_command_jobs",
            ),
            daemon=True,
        ),
        threading.Thread(target=run_periodic_task, args=(handle_active_sos_tasks, 60, "handle_active_sos_tasks"), daemon=True),
        threading.Thread(target=run_periodic_task, args=(handle_new_alert_broadcast, 60, "handle_new_alert_broadcast"), daemon=True),
        threading.Thread(target=run_periodic_task, args=(check_radio_alerts_file, 5, "check_radio_alerts_file"), daemon=True),
        threading.Thread(target=run_periodic_task, args=(handle_nws_alert_broadcasts, 60, "handle_nws_alert_broadcasts"), daemon=True),
        threading.Thread(target=run_periodic_task, args=(handle_periodic_weather_broadcasts, 60, "handle_periodic_weather_broadcasts"), daemon=True),
        threading.Thread(target=run_periodic_task, args=(handle_daily_forecasts, 60, "handle_daily_forecasts"), daemon=True),
        threading.Thread(target=run_periodic_task, args=(handle_custom_broadcasts, 60, "handle_custom_broadcasts"), daemon=True),
        threading.Thread(target=run_periodic_task, args=(update_dispatcher_status, 30, "update_dispatcher_status"), daemon=True),
        threading.Thread(target=run_periodic_task, args=(run_health_monitor, 60, "run_health_monitor"), daemon=True),
        threading.Thread(target=run_periodic_task, args=(run_welfare_tasks, 60, "run_welfare_tasks"), daemon=True),
        threading.Thread(target=run_periodic_task, args=(run_stock_tasks, 60, "run_stock_tasks"), daemon=True),
        threading.Thread(target=run_periodic_task, args=(run_safety_timers, 60, "run_safety_timers"), daemon=True),
        threading.Thread(target=run_periodic_task, args=(run_radio_tasks, 30, "run_radio_tasks"), daemon=True),
        threading.Thread(target=run_periodic_task, args=(export_radio_backups, 6 * 3600, "export_radio_config"), daemon=True),
    ]
    if auto_backup_interval_seconds > 0:
        tasks.append(
            threading.Thread(
                target=run_periodic_task,
                args=(run_auto_db_backup, auto_backup_interval_seconds, "run_auto_db_backup"),
                daemon=True,
            )
        )

    for task in tasks:
        task_args = getattr(task, "_args", ())
        if len(task_args) >= 3:
            task.name = f"task:{task_args[2]}"
        task.start()

    essential_threads = {"sender": sender_thread, "command processor": command_processor_thread, "inbound": inbound_thread}
    for task in tasks:
        essential_threads[task.name] = task

    try:
        while True:
            time.sleep(15)
            radio_problem = check_radio_health(iface)
            if radio_problem:
                fatal_radio_failure(radio_problem)
            dead = [name for name, thread in essential_threads.items() if not thread.is_alive()]
            if dead:
                fatal_exit(f"Worker thread(s) stopped unexpectedly: {', '.join(dead)}", source="watchdog:thread_died")
            hung = stale_workers()
            if hung:
                fatal_exit(f"Worker(s) stopped responding: {', '.join(hung)}", source="watchdog:hung")
            # All workers alive and turning: tell systemd we are healthy. If this loop
            # itself hangs, the pings stop and systemd restarts the dispatcher.
            sd_notify("WATCHDOG=1")
    except KeyboardInterrupt:
        logging.info("KeyboardInterrupt detected. Shutting down...")
    finally:
        enqueue_command(None, None)
        inbound_queue.put(None)
        send_priority_queue.put(None)
        send_queue.put(None)
        iface_ref = iface
        iface = None
        update_dispatcher_status()
        if iface_ref:
            iface_ref.close()


class Dispatcher:
    """Main dispatcher entrypoint."""

    def run(self):
        main()
