"""Gateway health monitoring: internet status, admin notifications, daily summary.

Admin notices go to ADMIN-tagged subscribers by mesh DM and by email (their subscriber
email plus ADMIN_ALERT_EMAILS). Email is queued, so notices raised while the internet is
down are delivered once it returns.
"""
import json
import logging
import os
import re
import shutil
import signal
import socket
import time
from datetime import datetime

import gb_db
import settings
from . import core
from .email_queue import queue_email_task
from .messaging import FAILED_DM_MAX_ATTEMPTS, _message_age_seconds, broadcast_to_subscribers, note_unsaved, send_meshtastic_message, send_probe

ADMIN_PREFIX = "\U0001F6E0️ GB"
INTERNET_CHECK_TARGETS = (("api.weather.gov", 443), ("1.1.1.1", 53), ("8.8.8.8", 53))
NOAA_TEST_STALE_DAYS = 8  # NOAA stations send a Required Weekly Test

_last_notice = {}  # notice code -> time sent
# Notices that report good news or routine status: logged at INFO so real warnings stand out.
ROUTINE_NOTICES = {"daily_summary", "startup", "noaa_online", "noaa_signal_back", "radio_rx_ok", "internet_up"}


def _notice_log_level(code):
    code = str(code)
    return logging.INFO if code in ROUTINE_NOTICES or code.endswith("_ok") else logging.WARNING
_internet = {"first_fail": None, "first_ok": None}
_monitor_state = {"receiver_state": None, "receiver_reported": None, "receiver_no_signal": False, "damaged_header_seen": None, "gave_up_baseline": None, "gave_up_window_start": 0.0, "dead_letters": None, "last_error_stamp": None}


# --- admin notifications ------------------------------------------------------------

def _admin_nodes():
    with core.subscribers_lock:
        return {
            node_id: data
            for node_id, data in core.subscribers.items()
            if not data.get("blocked", False) and "ADMIN" in [str(t).upper() for t in (data.get("tags") or [])]
        }


def admin_email_recipients():
    emails = {str(d.get("email")).strip().lower() for d in _admin_nodes().values() if d.get("email")}
    emails.update(e.lower() for e in getattr(settings, "ADMIN_ALERT_EMAILS", []) or [])
    return sorted(e for e in emails if "@" in e)


def notify_admins(
    code, mesh_text, email_subject=None, email_body=None, cooldown_mins=None, force=False, exclude_mesh=(), email=True
):
    """Notify admins by mesh DM and email. Repeats of the same code are throttled."""
    cooldown = (cooldown_mins if cooldown_mins is not None else getattr(settings, "ADMIN_ALERT_COOLDOWN_MINS", 30)) * 60
    now = time.time()
    if not force and now - _last_notice.get(code, 0) < cooldown:
        return False
    _last_notice[code] = now
    logging.log(_notice_log_level(code), f"Admin notice [{code}]: {mesh_text}")

    admins = _admin_nodes()
    for node_id in set(admins) - set(exclude_mesh or ()):
        send_meshtastic_message(f"{ADMIN_PREFIX}: {mesh_text}", destinationId=node_id, wantAck=True, priority=True)

    subject = email_subject or f"[GuardianBridge] {mesh_text[:80]}"
    body = email_body or mesh_text
    for recipient in admin_email_recipients() if email else ():
        try:
            queue_email_task(
                {
                    "recipient": recipient,
                    "subject": subject,
                    "body": f"{body}\n\nTime: {datetime.now(core.local_tz).strftime('%Y-%m-%d %H:%M %Z')}",
                    "sender_node": "GuardianBridge",
                    "is_system": True,
                }
            )
        except Exception as e:
            note_unsaved()   # a once-only notice (safety timer) is then sent again until saved
            logging.error(f"Could not queue admin email to {recipient}: {e}")
    if not admins and not admin_email_recipients():
        logging.warning("No admins (ADMIN tag) or ADMIN_ALERT_EMAILS configured to receive notices.")
    return True


# --- startup / shutdown -------------------------------------------------------------

SYSTEM_STOP_REASON = "Stopped by the system (service restart, update or shutdown)"


def record_system_stop(signum, frame):
    """SIGTERM handler (systemctl stop/restart, reboot): note the normal stop, then end exactly as
    before, by the default action, so shutdown itself does not change."""
    record_exit_reason(SYSTEM_STOP_REASON)
    signal.signal(signum, signal.SIG_DFL)
    os.kill(os.getpid(), signum)


def _stop_label(reason):
    """How an earlier stop is listed in the startup notice."""
    if reason == SYSTEM_STOP_REASON:
        return "normal stop"
    return reason or "no recorded stop: power loss or crash"


def record_exit_reason(reason):
    """Called before an intentional exit so the next start can report why."""
    try:
        state = core.load_json(settings.DISPATCHER_STATE_FILE) or {}
        state["last_exit_reason"] = str(reason)[:300]
        state["last_exit_time"] = datetime.now(core.local_tz).isoformat()
        core.save_json(settings.DISPATCHER_STATE_FILE, state)
    except Exception:
        pass


def announce_startup():
    """Tell admins the gateway started, including why it restarted. Restart storms are summarized."""
    with core.dispatcher_state_lock:
        reason = core.dispatcher_state.pop("last_exit_reason", None)
        core.dispatcher_state.pop("last_exit_time", None)
        last_notice_iso = core.dispatcher_state.get("last_startup_notice")
        suppressed = int(core.dispatcher_state.get("startups_since_notice", 0))
        now = datetime.now(core.local_tz)
        recent = False
        if last_notice_iso:
            try:
                recent = (now - datetime.fromisoformat(last_notice_iso)).total_seconds() < 30 * 60
            except ValueError:
                recent = False
        if recent:
            core.dispatcher_state["startups_since_notice"] = suppressed + 1
            core.dispatcher_state.setdefault("startup_reasons", []).append(_stop_label(reason))
            core.save_json(settings.DISPATCHER_STATE_FILE, core.dispatcher_state)
            return False
        earlier = core.dispatcher_state.pop("startup_reasons", [])
        core.dispatcher_state["last_startup_notice"] = now.isoformat()
        core.dispatcher_state["startups_since_notice"] = 0
        core.save_json(settings.DISPATCHER_STATE_FILE, core.dispatcher_state)

    if reason == SYSTEM_STOP_REASON:
        text = "Gateway started again after a normal stop (service restart, update or reboot)."
    elif reason:
        text = f"Gateway restarted automatically after: {reason}"
    else:
        # Every normal stop is recorded (record_system_stop), so none means it ended abruptly.
        text = "Gateway started with no recorded stop (power loss, crash, or first start)."
    if suppressed:
        # Starts within 30 min of a notice are not announced; they are counted until the next one.
        since = ""
        try:
            last = datetime.fromisoformat(last_notice_iso).astimezone(core.local_tz)
            since = f" since the last notice at {last.strftime('%-I:%M %p')}" + ("" if last.date() == now.date() else f" {last.strftime('%b %-d')}")
        except (TypeError, ValueError):
            pass
        text += f" Also restarted {suppressed} more time(s){since} ({'; '.join(earlier[-3:])})."
    notify_admins("startup", text, force=True)
    return True


# --- internet ----------------------------------------------------------------------

def check_internet(timeout=4.0):
    for host, port in INTERNET_CHECK_TARGETS:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except OSError:
            continue
    return False


def _receiver_status():
    path = getattr(settings, "SAME_RECEIVER_STATUS_FILE", None)
    if not path or not os.path.exists(path):
        return {}
    status = core.load_json(path) or {}
    # The receiver refreshes its status at least every minute; older means it is not running.
    try:
        age = (datetime.now(core.local_tz) - datetime.fromisoformat(status.get("updated_at"))).total_seconds()
        if age > 300:
            status = dict(status, state="not running")
    except (TypeError, ValueError):
        pass
    return status


def noaa_receiver_listening():
    return _receiver_status().get("state") == "listening"


def receiver_hears_nothing(status):
    """Listening, but only static for a while (noaa_audio.SignalMonitor): antenna or cable."""
    return status.get("state") == "listening" and status.get("signal") == "none"


def update_internet_state(is_up, now_ts=None):
    """Apply hysteresis and announce changes. Returns 'down'/'up' on a change, else None."""
    now_ts = now_ts if now_ts is not None else time.time()
    with core.dispatcher_state_lock:
        current = (core.dispatcher_state.get("internet") or {}).get("state", "up")
    if is_up:
        _internet["first_fail"] = None
        _internet["first_ok"] = _internet["first_ok"] or now_ts
        if current == "down" and now_ts - _internet["first_ok"] >= getattr(settings, "INTERNET_UP_AFTER_MINS", 3) * 60:
            _set_internet_state("up")
            return "up"
    else:
        _internet["first_ok"] = None
        _internet["first_fail"] = _internet["first_fail"] or now_ts
        if current == "up" and now_ts - _internet["first_fail"] >= getattr(settings, "INTERNET_DOWN_AFTER_MINS", 10) * 60:
            _set_internet_state("down")
            return "down"
    return None


def _set_internet_state(state):
    with core.dispatcher_state_lock:
        core.dispatcher_state["internet"] = {"state": state, "since": datetime.now(core.local_tz).isoformat()}
        core.save_json(settings.DISPATCHER_STATE_FILE, core.dispatcher_state)

    radio_alerts = noaa_receiver_listening()
    if state == "down":
        alerts_note = "NOAA radio alerts still active." if radio_alerts else "Weather alerts unavailable."
        user_text = f"⚠️ GuardianBridge lost internet. {alerts_note} Email relay paused. SOS and mesh messages still work."
        admin_text = f"Internet DOWN. {alerts_note} Email is queued until it returns."
    else:
        user_text = "✅ GuardianBridge internet restored. Weather alerts and email are working again."
        admin_text = "Internet restored."
    broadcast_to_subscribers(user_text, "alerts")
    notify_admins(f"internet_{state}", admin_text, force=True)


def internet_state():
    with core.dispatcher_state_lock:
        return (core.dispatcher_state.get("internet") or {}).get("state", "up")


# --- periodic checks -----------------------------------------------------------------

def _check_damaged_header(status):
    """Tell the admins when the receiver heard an alert header it could not read (static on all
    copies). Weekly and monthly tests are only logged; read (recovered) headers go out as alerts."""
    damaged = status.get("damaged_header") if isinstance(status.get("damaged_header"), dict) else {}
    at = str(damaged.get("at") or "")
    previous = _monitor_state.get("damaged_header_seen")   # None: first look since start
    _monitor_state["damaged_header_seen"] = at
    if previous is None or not at or at == previous or damaged.get("recovered"):
        return
    copies = [str(c) for c in damaged.get("copies") or []]
    if copies and all(re.search(r"-(RWT|RMT)-", c) for c in copies):
        return
    notify_admins(
        "noaa_damaged_header",
        "NOAA radio heard an alert it could not read (static). Check weather.gov or another weather radio.",
        force=True,
    )


NOAA_STALLS_WARN = 3   # audio stalls (receiver restarted) within an hour before admins are told


def _check_audio_stalls(status, now=None):
    """The receiver restarts itself when no audio reaches the decoder for 30 s. Once is a hiccup;
    again and again means a failing dongle, cable or USB port: tell the admins."""
    now = now or datetime.now(core.local_tz)
    recent = 0
    for stamp in status.get("audio_stalls") or []:
        try:
            if (now - datetime.fromisoformat(str(stamp))).total_seconds() <= 3600:
                recent += 1
        except (TypeError, ValueError):
            continue
    if recent >= NOAA_STALLS_WARN:
        notify_admins(
            "noaa_audio_stalls",
            f"NOAA receiver audio stopped {recent} times in the last hour and was restarted each time. "
            "Radio alerts may be missed: check the dongle, its USB cable and port.",
            cooldown_mins=6 * 60,
        )


def _check_receiver():
    if not getattr(settings, "NOAA_SDR_ENABLED", True):
        return
    status = _receiver_status()
    _check_damaged_header(status)
    _check_audio_stalls(status)
    state = status.get("state") or "not running"
    previous = _monitor_state["receiver_state"]
    _monitor_state["receiver_state"] = state
    if previous is None:
        # First observation after startup: just record it.
        _monitor_state["receiver_reported"] = "up" if state == "listening" else "down"
        return
    # "Offline" only when it is still not listening at the next check (about a minute): the receiver
    # restarts itself in seconds (stuck audio, a pipeline hiccup, the 6-hourly rescan), and that
    # used to send an offline and an online notice whenever a check fell in those seconds.
    reported = _monitor_state["receiver_reported"]
    if state == "listening":
        if reported != "up":
            freq = status.get("frequency_mhz")
            # After an "offline" the admins were sent, "online" always follows (not held back by
            # the cooldown of an earlier "online"), or they would think it is still down.
            notify_admins("noaa_online", f"NOAA radio receiver online ({freq:.3f} MHz)." if freq else "NOAA radio receiver online.",
                          force=reported == "down_told")
        _monitor_state["receiver_reported"] = "up"
    elif previous != "listening" and reported == "up":
        told = notify_admins("noaa_offline", f"NOAA radio receiver offline ({state}). Offline weather alerts unavailable.")
        _monitor_state["receiver_reported"] = "down_told" if told else "down"
    no_signal = receiver_hears_nothing(status)
    if no_signal and not _monitor_state["receiver_no_signal"]:
        freq = status.get("frequency_mhz")
        told = notify_admins(
            "noaa_no_signal",
            f"NOAA receiver hears only static{f' on {freq:.3f} MHz' if freq else ''}: no station for 5+ min. "
            "Radio alerts will not arrive. Check the antenna and cable.",
            cooldown_mins=12 * 60,
        )
        _monitor_state["receiver_no_signal"] = "told" if told else True
    elif not no_signal and _monitor_state["receiver_no_signal"]:
        if state == "listening" and status.get("signal") == "heard" and _monitor_state["receiver_no_signal"] == "told":
            notify_admins("noaa_signal_back", "NOAA receiver hears the station again.", force=True)
        _monitor_state["receiver_no_signal"] = False
    if state == "listening":
        last_test = status.get("last_test_at") or status.get("listening_since")
        try:
            age_days = (datetime.now(core.local_tz) - datetime.fromisoformat(last_test)).total_seconds() / 86400
        except (TypeError, ValueError):
            age_days = 0
        if age_days > NOAA_TEST_STALE_DAYS:
            notify_admins(
                "noaa_no_test",
                f"NOAA receiver has not heard a weekly test in {int(age_days)} days. Check antenna/frequency.",
                cooldown_mins=24 * 60,
            )


def _check_disk():
    try:
        usage = shutil.disk_usage(settings.DATA_DIR)
    except OSError:
        return
    free_pct = usage.free * 100.0 / usage.total if usage.total else 100.0
    if free_pct < getattr(settings, "DISK_FREE_WARN_PERCENT", 5):
        notify_admins("disk_low", f"Disk space low: {free_pct:.1f}% free on the data drive.", cooldown_mins=6 * 60)


# Admins are told about DMs only when they stay unconfirmed: a single "not delivered" report
# often means the confirmation was lost on a busy channel while the message itself arrived.
DELIVERY_NOTICE_AGE_SECONDS = 30 * 60
DELIVERY_NOTICE_MIN_MESSAGES = 3


def _check_delivery():
    now = time.time()
    gave_up_total = core.get_delivery_stats().get("gave_up", 0)
    if _monitor_state["gave_up_baseline"] is None or now - _monitor_state["gave_up_window_start"] > 6 * 3600:
        _monitor_state["gave_up_baseline"] = gave_up_total
        _monitor_state["gave_up_window_start"] = now
    gave_up = gave_up_total - _monitor_state["gave_up_baseline"]
    try:
        queued = gb_db.fetch_failed_dm_queue()
    except Exception as e:
        logging.error(f"Delivery check could not read the retry queue: {e}")
        return
    stuck = [m for m in queued if _message_age_seconds(m) >= DELIVERY_NOTICE_AGE_SECONDS]
    if len(stuck) + gave_up < DELIVERY_NOTICE_MIN_MESSAGES:
        return
    # Only on a quiet channel: the notice itself is a radio message (checked again next round).
    if not core.send_priority_queue.empty() or not core.send_queue.empty():
        return
    nodes = sorted({str(m.get("destination_id")) for m in stuck if m.get("destination_id")})
    node_text = ", ".join(nodes[:3]) + (f" +{len(nodes) - 3}" if len(nodes) > 3 else "")
    parts = []
    if stuck:
        parts.append(f"No delivery confirmation for 30+ min: {len(stuck)} msg(s) to {node_text}. "
                     "They may have arrived (confirmations get lost on a busy channel); retrying.")
    if gave_up:
        parts.append(f"{gave_up} msg(s) given up after {FAILED_DM_MAX_ATTEMPTS} retries.")
    if notify_admins("delivery_unconfirmed", " ".join(parts), cooldown_mins=3 * 60):
        _monitor_state["gave_up_baseline"] = gave_up_total
        _monitor_state["gave_up_window_start"] = now


def _check_queues():
    try:
        backlog = gb_db.count_command_jobs(statuses=("queued", "running"))
        dead = gb_db.count_command_dead_letters()
    except Exception as e:
        notify_admins("db_error", f"Database check failed: {e}")
        return
    if backlog >= 20:
        notify_admins("command_backlog", f"Command backlog is {backlog} items.")
    if _monitor_state["dead_letters"] is not None and dead > _monitor_state["dead_letters"]:
        notify_admins("dead_letters", f"{dead} command(s) failed and are in the dead-letter list (see MAP).")
    _monitor_state["dead_letters"] = dead
    depth = core.send_queue.qsize() + core.send_priority_queue.qsize()
    if depth >= 60:
        notify_admins("send_backlog", f"{depth} messages waiting to be sent by radio.")


def _check_errors():
    with core.runtime_error_lock:
        last_error = dict(core.runtime_last_error) if isinstance(core.runtime_last_error, dict) else None
    stamp = (last_error or {}).get("timestamp") or ""
    if _monitor_state.get("last_error_stamp") is None:
        _monitor_state["last_error_stamp"] = stamp  # baseline at startup (already-known error is not re-sent)
        return
    if stamp and stamp != _monitor_state["last_error_stamp"]:
        _monitor_state["last_error_stamp"] = stamp
        source = last_error.get("source", "unknown")
        notify_admins(f"error:{source}", f"Error in {source}: {str(last_error.get('message'))[:120]}", cooldown_mins=60)


EMAIL_FAILURES_ALERT = 3          # failed attempts in a row (the processor runs every 5 min)
EMAIL_STUCK_SECONDS = 30 * 60     # an email waiting this long means sending is not happening
EMAIL_PROCESSOR_STALE_SECONDS = 30 * 60
_email_alerted = set()


def email_configured():
    return bool(getattr(settings, "EMAIL_USER", "") and (getattr(settings, "SMTP_SERVER", "") or getattr(settings, "IMAP_SERVER", "")))


def email_status(now_ts=None):
    now_ts = now_ts if now_ts is not None else time.time()
    status = core.load_json(getattr(settings, "EMAIL_STATUS_FILE", "")) or {}
    send = status.get("send") or {}
    receive = status.get("receive") or {}
    try:
        waiting = gb_db.count_outgoing_emails()
        oldest = gb_db.oldest_outgoing_email_ts()
    except Exception:
        waiting, oldest = None, None
    try:
        processor_age = now_ts - os.path.getmtime(settings.EMAIL_PROCESSOR_LASTRUN_FILE)
    except OSError:
        processor_age = None
    return {
        "configured": email_configured(),
        "admin_recipients": len(admin_email_recipients()),
        "send_last_ok": send.get("last_ok"),
        "send_failures": int(send.get("failures") or 0),
        "send_error": send.get("last_error") if send.get("failures") else None,
        "receive_last_ok": receive.get("last_ok"),
        "receive_failures": int(receive.get("failures") or 0),
        "receive_error": receive.get("last_error") if receive.get("failures") else None,
        "waiting": waiting,
        "oldest_waiting_mins": int((now_ts - oldest) // 60) if oldest else None,
        "processor_last_run_mins": int(processor_age // 60) if processor_age is not None else None,
    }


def _email_problems(st):
    problems = {}
    if st["send_failures"] >= EMAIL_FAILURES_ALERT:
        problems["email_send"] = f"Email sending has failed {st['send_failures']} times in a row: {st['send_error']}"
    elif st["oldest_waiting_mins"] is not None and st["oldest_waiting_mins"] * 60 >= EMAIL_STUCK_SECONDS:
        problems["email_send"] = f"{st['waiting']} email(s) waiting over {st['oldest_waiting_mins']} min without being sent."
    if st["receive_failures"] >= EMAIL_FAILURES_ALERT:
        problems["email_receive"] = (
            f"Checking for incoming email has failed {st['receive_failures']} times: {st['receive_error']}. "
            "Email to radios is not being delivered."
        )
    if st["processor_last_run_mins"] is not None and st["processor_last_run_mins"] * 60 >= EMAIL_PROCESSOR_STALE_SECONDS:
        problems["email_processor"] = f"The email processor has not run for {st['processor_last_run_mins']} min (cron)."
    return problems


def _check_email(now_ts=None):
    """Tell admins (by mesh: email may be what is broken) when email stops working."""
    if not email_configured():
        return
    if internet_state() == "down":
        return  # expected while offline; admins already know the internet is down
    st = email_status(now_ts)
    problems = _email_problems(st)
    for code, text in problems.items():
        if code not in _email_alerted:
            _email_alerted.add(code)
            notify_admins(code, f"{text} SOS and alerts still go out by mesh.", force=True, email=False)
        else:
            notify_admins(code, f"Still failing: {text}", cooldown_mins=6 * 60, email=False)
    for code in sorted(_email_alerted - set(problems)):
        _email_alerted.discard(code)
        label = {"email_send": "Email sending", "email_receive": "Incoming email", "email_processor": "The email processor"}[code]
        notify_admins(f"{code}_ok", f"{label} is working again.", force=True)


def _coverage():
    from .sos import responder_coverage

    return responder_coverage()


def coverage_text(coverage):
    return ", ".join(f"{code} {v['reachable']}/{v['responders']}" for code, v in coverage.items())


def _check_responders():
    """Warn admins when nobody who would receive an SOS has been heard recently."""
    coverage = _coverage()
    responder_codes = [c for c in coverage if c != "ADMIN"]
    total = sum(coverage[c]["responders"] for c in responder_codes) + coverage["ADMIN"]["responders"]
    reachable = sum(coverage[c]["reachable"] for c in responder_codes) + coverage["ADMIN"]["reachable"]
    if total and not reachable:
        notify_admins(
            "no_reachable_responders",
            f"No SOS responder or admin heard in {settings.SOS_RESPONDER_STALE_HOURS} h. An SOS would go network-wide immediately.",
            cooldown_mins=12 * 60,
        )
    elif not total:
        notify_admins("no_responders", "No SOS responders or admins are tagged. Tag responders in MAP > Users.", cooldown_mins=24 * 60)


PROBE_WAIT_SECONDS = 600
PROBE_TARGETS = 2
_rx_state = {"probe_ts": None, "probed": [], "alerted": False}


def _probe_targets():
    with core.subscribers_lock:
        candidates = [
            n for n, d in core.subscribers.items() if not d.get("blocked", False) and n != core.gateway_node_id
        ]
    # Most recently heard first: the likeliest to answer.
    candidates.sort(key=lambda n: core.node_last_heard(n) or 0, reverse=True)
    return candidates[:PROBE_TARGETS]


def radio_silence_seconds(now_ts=None):
    """Seconds since the radio last heard another node. Live (now_ts None) on the monotonic clock,
    so a corrected wall clock cannot fake hours of silence; with now_ts, on the wall clock (tests)."""
    if now_ts is None:
        return time.monotonic() - max(core.last_radio_rx_mono or 0, core.process_start_mono)
    return now_ts - max(core.last_radio_rx_ts or 0, core.process_start_ts)


def _check_radio_rx(now_ts=None):
    """Detect a radio that is connected but hears nothing (antenna off, damaged receiver)."""
    hours = int(getattr(settings, "RADIO_SILENT_PROBE_HOURS", 2) or 0)
    if hours <= 0 or core.iface is None:
        return
    silent = radio_silence_seconds(now_ts)
    now_ts = now_ts if now_ts is not None else time.monotonic()  # probe times in the same time base
    if silent < hours * 3600:
        if _rx_state["alerted"]:
            notify_admins("radio_rx_ok", "Gateway radio is hearing the mesh again.", force=True)
        _rx_state.update(probe_ts=None, probed=[], alerted=False)
        return
    if _rx_state["probe_ts"] is None or now_ts - _rx_state["probe_ts"] > hours * 3600:
        targets = _probe_targets()
        _rx_state.update(probe_ts=now_ts, probed=targets)
        logging.warning(f"Radio has heard nothing for {silent / 3600:.1f} h; sending receive-check pings to {targets}.")
        for node_id in targets:
            send_probe(node_id)
        return
    if not _rx_state["alerted"] and now_ts - _rx_state["probe_ts"] >= PROBE_WAIT_SECONDS:
        _rx_state["alerted"] = True
        probed = len(_rx_state["probed"])
        notify_admins(
            "radio_rx_silent",
            f"Gateway radio has heard nothing for {silent / 3600:.0f} h and {probed} test ping(s) got no answer. "
            "Check the antenna and radio (or every other radio may be off).",
            email_subject="[GuardianBridge] Gateway radio may not be receiving",
            force=True,
        )


def _heartbeat_due(now):
    time_str = getattr(settings, "ADMIN_HEARTBEAT_TIME", "")
    if not time_str:
        return False
    try:
        hh, mm = (int(x) for x in time_str.split(":"))
    except ValueError:
        return False
    minutes_since = (now.hour * 60 + now.minute) - (hh * 60 + mm)
    if not 0 <= minutes_since <= 30:
        return False
    with core.dispatcher_state_lock:
        return core.dispatcher_state.get("admin_heartbeat_date") != str(now.date())


def send_daily_summary(now):
    with core.dispatcher_state_lock:
        core.dispatcher_state["admin_heartbeat_date"] = str(now.date())
        core.save_json(settings.DISPATCHER_STATE_FILE, core.dispatcher_state)
    radio_ok = core.iface is not None and core.check_radio_health(core.iface) is None
    receiver = _receiver_status()
    rx_state = receiver.get("state", "not running") if getattr(settings, "NOAA_SDR_ENABLED", True) else "disabled"
    if receiver_hears_nothing(receiver) and rx_state == "listening":
        rx_state = "listening but NO STATION HEARD (check antenna)"
    stats = core.get_delivery_stats()
    try:
        subs = gb_db.count_subscribers()
        active_sos = gb_db.count_active_sos_logs()
        pending = gb_db.count_failed_dm_queue()
    except Exception:
        subs = active_sos = pending = "?"
    try:
        usage = shutil.disk_usage(settings.DATA_DIR)
        disk = f"{usage.free * 100.0 / usage.total:.0f}% free"
    except OSError:
        disk = "unknown"
    uptime_h = (time.time() - core.process_start_ts) / 3600
    try:
        from .profiles import incomplete_profiles

        incomplete = len(incomplete_profiles())
    except Exception:
        incomplete = "?"
    em = _safe_email_status() or {}
    if not em.get("configured"):
        email_line = "not set up"
    elif em.get("send_failures") or em.get("receive_failures"):
        email_line = f"PROBLEM ({em.get('send_error') or em.get('receive_error')})"
    else:
        email_line = f"OK (last sent {em.get('send_last_ok') or 'not yet'})"
    try:
        coverage = coverage_text(_coverage())
    except Exception:
        coverage = "unknown"
    mesh = (
        f"Daily OK. Radio {'OK' if radio_ok else 'PROBLEM'}, internet {internet_state()}, NOAA rx {rx_state}, "
        f"{subs} subs, {active_sos} active SOS, DMs {stats.get('delivered', 0)}+{stats.get('implicit', 0)} ok/{stats.get('failed', 0)} failed."
    )
    body = "\n".join(
        [
            "GuardianBridge daily status",
            "",
            f"Radio link: {'OK' if radio_ok else 'PROBLEM'}",
            f"Internet: {internet_state()}",
            f"NOAA Weather Radio receiver: {rx_state}"
            + (f" on {receiver.get('frequency_mhz'):.3f} MHz" if receiver.get("frequency_mhz") else ""),
            f"Last NOAA weekly test heard: {receiver.get('last_test_at') or 'never'}",
            f"Subscribers: {subs}",
            f"Active SOS: {active_sos}",
            f"Responders heard in last {settings.SOS_RESPONDER_STALE_HOURS} h (reachable/tagged): {coverage}",
            f"DMs since start: {stats.get('delivered', 0)} delivered, {stats.get('implicit', 0)} probably delivered, {stats.get('failed', 0)} failed",
            f"DMs waiting for retry: {pending}",
            f"Subscribers missing contact details: {incomplete} (MAP > Users)",
            f"Email: {email_line}",
            f"Disk: {disk}",
            f"Dispatcher uptime: {uptime_h:.1f} h",
        ]
    )
    notify_admins("daily_summary", mesh, email_subject="[GuardianBridge] Daily status", email_body=body, force=True)


def _safe_email_status():
    try:
        return email_status()
    except Exception:
        return None


def _safe_count_journal():
    try:
        return max(0, gb_db.count_outgoing_mesh() - gb_db.mesh_ack_count())
    except Exception:
        return None


def _last_backup_info():
    info = {}
    try:
        names = [n for n in os.listdir(settings.AUTO_BACKUP_DIR) if n.startswith("guardianbridge_db_") and n.endswith(".db")]
        if names:
            newest = max(names, key=lambda n: os.path.getmtime(os.path.join(settings.AUTO_BACKUP_DIR, n)))
            info["local"] = datetime.fromtimestamp(os.path.getmtime(os.path.join(settings.AUTO_BACKUP_DIR, newest)), core.local_tz).isoformat()
    except OSError:
        pass
    ext = getattr(settings, "EXTERNAL_BACKUP_DIR", "")
    info["drive"] = "unavailable" if ext else "disabled"
    try:
        with open(os.path.join(settings.DATA_DIR, "restore_drill.json")) as f:
            drill = json.load(f)
        info["restore_ok"] = drill.get("ok")
        info["restore_success"] = drill.get("last_success") or (drill.get("at") if drill.get("ok") else None)
    except (OSError, ValueError, AttributeError):
        pass
    marker = os.path.join(settings.DATA_DIR, "external_backup.ok")
    try:
        if ext and os.path.isfile(marker):
            info["external"] = datetime.fromtimestamp(os.path.getmtime(marker), core.local_tz).isoformat()
        latest = os.path.join(ext, "LATEST.txt") if ext else ""
        if ext and os.path.isdir(ext) and os.stat(ext).st_dev != os.stat(settings.DATA_DIR).st_dev:
            info["drive"] = "mounted"
        if info["drive"] == "mounted" and os.path.isfile(latest):
            info["external"] = datetime.fromtimestamp(os.path.getmtime(latest), core.local_tz).isoformat()
    except OSError:
        pass
    return info


def run_health_monitor(now=None):
    """Periodic task (every 60 s)."""
    now = now or datetime.now(core.local_tz)
    change = update_internet_state(check_internet())
    if change:
        logging.warning(f"Internet state changed: {change}")
    for check in (
        _check_receiver,
        _check_disk,
        _check_delivery,
        _check_queues,
        _check_errors,
        _check_responders,
        _check_radio_rx,
        _check_email,
    ):
        try:
            check()
        except Exception as e:
            logging.error(f"Health check {check.__name__} failed: {e}", exc_info=True)
    if _heartbeat_due(now):
        send_daily_summary(now)


def status_snapshot():
    receiver = _receiver_status()
    try:
        coverage = _coverage()
    except Exception:
        coverage = {}
    try:
        welfare_open = gb_db.get_open_welfare_check() is not None
    except Exception:
        welfare_open = False
    return {
        "version": settings.SERVER_VERSION,
        "internet": internet_state(),
        "internet_since": (core.dispatcher_state.get("internet") or {}).get("since"),
        "responder_coverage": coverage,
        "responder_stale_hours": getattr(settings, "SOS_RESPONDER_STALE_HOURS", 6),
        "welfare_open": welfare_open,
        "radio_last_rx": (
            datetime.fromtimestamp(core.last_radio_rx_ts, core.local_tz).isoformat() if core.last_radio_rx_ts else None
        ),
        "radio_rx_alert": bool(_rx_state["alerted"]),
        "unsent_messages": _safe_count_journal(),
        "email": _safe_email_status(),
        "gateway_node_id": core.gateway_node_id,
        "last_backup": _last_backup_info(),
        "noaa_receiver": {
            "state": receiver.get("state", "not running") if getattr(settings, "NOAA_SDR_ENABLED", True) else "disabled",
            "frequency_mhz": receiver.get("frequency_mhz"),
            "mode": receiver.get("mode"),
            # checking | heard | none (static only: antenna?) | null (not checked)
            "signal": receiver.get("signal") if receiver.get("state") == "listening" else None,
            "last_test_at": receiver.get("last_test_at"),
            "last_message_at": receiver.get("last_message_at"),
        },
    }
