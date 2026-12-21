import logging
import os
import threading
from datetime import date, datetime, timedelta
from typing import Any, Dict, Optional

import pytz

import gb_db
import settings
import sun_moon
from . import core
from .messaging import NoticeRetries, broadcast_to_subscribers, durable_sends, send_meshtastic_message


def highlight_extreme_conditions(text: Optional[str]) -> str:
    if not text:
        return ""
    text_lower = text.lower()
    flags = {emoji for keyword, emoji in core.EXTREME_FORECAST_FLAGS if keyword in text_lower}
    return " ".join(sorted(list(flags)))


def get_alert_emoji(headline: str) -> str:
    headline_lower = headline.lower()
    for keyword, emoji in core.NWS_ALERT_EMOJIS:
        if keyword in headline_lower:
            return emoji
    return core.PREFIX_ALERT


def _find_forecast_period(
    periods: list[Dict[str, Any]],
    now: datetime,
    is_daytime: Optional[bool] = None,
    target_date: Optional[date] = None,
) -> Optional[Dict[str, Any]]:
    target_date = target_date or now.date()
    for period in periods:
        try:
            start_time = datetime.fromisoformat(period.get("startTime", "").replace("Z", "+00:00"))
            if is_daytime is not None:
                if start_time.astimezone(core.local_tz).date() == target_date and period.get("isDaytime") == is_daytime:
                    return period
            else:
                end_time = datetime.fromisoformat(period.get("endTime", "").replace("Z", "+00:00"))
                if start_time <= now < end_time:
                    return period
        except (ValueError, KeyError):
            continue
    if is_daytime is None:
        for period in periods:
            try:
                start_time = datetime.fromisoformat(period.get("startTime", "").replace("Z", "+00:00"))
                if start_time >= now:
                    logging.info(f"No active forecast found. Falling back to next upcoming period: {period.get('name')}")
                    return period
            except (ValueError, KeyError):
                continue
    return None


# Observations normally arrive about an hour old; older than this the reading is labelled
# with its time, so an old reading (internet down) is never presented as current.
WEATHER_STALE_LABEL_MINUTES = 120


def current_weather_line(data, now: Optional[datetime] = None) -> Optional[str]:
    """'Currently: 45°F, 53%RH', with '(as of 9:00 AM)' when the reading is old. None if no data."""
    data = data or {}
    temp_f, humidity = data.get("temperature_f", "N/A"), data.get("humidity", "N/A")
    if temp_f == "N/A" and humidity == "N/A":
        return None
    line = f"{core.PREFIX_WEATHER} Currently: {temp_f}\u00b0F, {humidity}%RH"
    now = now or datetime.now(core.local_tz)
    stamp = data.get("observation_time") or data.get("timestamp")
    try:
        observed = datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
        if observed.tzinfo is None:
            observed = observed.replace(tzinfo=pytz.UTC)
    except (TypeError, ValueError):
        return line
    if (now - observed).total_seconds() > WEATHER_STALE_LABEL_MINUTES * 60:
        local = observed.astimezone(core.local_tz)
        fmt = "%-I:%M %p" if local.date() == now.astimezone(core.local_tz).date() else "%b %-d %-I:%M %p"
        line = line.replace("Currently:", "Last reading:") + f" (as of {local.strftime(fmt)})"
    return line


def _create_forecast_message(period: Optional[Dict[str, Any]], on_demand: bool = False) -> str:
    if not period:
        return "Not available"
    name = period.get("name", "N/A")
    short_fc = period.get("shortForecast", "N/A")
    temp = period.get("temperature", "N/A")
    temp_unit = period.get("temperatureUnit", "")
    flags = highlight_extreme_conditions(short_fc)
    if on_demand:
        message = f"{name}: {short_fc}, {temp}\u00b0{temp_unit}"
    else:
        message = f"{short_fc}, {temp}\u00b0{temp_unit}"
    if flags:
        message += f" {flags}"
    return message


def sun_moon_line(now: datetime, evening: bool) -> str:
    """Sunrise/sunset and moonrise/moonset for the forecast: today's in the morning, tomorrow's
    (marked so) in the evening. Empty when turned off or not downloaded yet."""
    if not getattr(settings, "SUN_MOON_TIMES", False):
        return ""
    try:
        cache = sun_moon.load_cache(settings.SUN_MOON_FILE)
        day = now.date() + timedelta(days=1) if evening else now.date()
        line = sun_moon.summary(day, cache, short=True, tz=core.local_tz)
    except Exception as e:
        logging.warning(f"Sun and moon times unavailable: {e}")
        return ""
    return f"Tomorrow: {line}" if line and evening else line


def get_current_forecast_message(with_sun_moon: bool = False) -> str:
    forecast_data = core.load_json(settings.WEATHER_FORECAST_FILE)
    if not forecast_data or "periods" not in forecast_data:
        return "No forecast data available."
    now = datetime.now(core.local_tz)
    current_period = _find_forecast_period(forecast_data["periods"], now, is_daytime=None)
    if not current_period:
        return "Unable to retrieve current or upcoming forecast."
    msg = f"{core.PREFIX_FORECAST} {_create_forecast_message(current_period, on_demand=True)}"
    extra = sun_moon_line(now, evening=now.hour >= 17) if with_sun_moon else ""
    return f"{msg}. {extra}" if extra else msg


# Grace windows for time-of-day schedules (minutes).
FORECAST_GRACE_MINS = 30
CATCH_UP_GRACE_MINS = 5


def _has_time_elapsed(last_time_iso: Optional[str], now: datetime, interval_mins: int) -> bool:
    if not last_time_iso:
        return True
    last_sent_time = datetime.fromisoformat(last_time_iso)
    return (now - last_sent_time).total_seconds() >= interval_mins * 60


def _broadcast_to_subscribers_with_optional_wait_warning(
    message: str,
    subscription_key: str,
    warn_queue_wait: bool = True,
    priority: bool = False,
    retry_on_fail: bool = False,
    exclude=None,
    urgent: str = None,
) -> None:
    kwargs = dict(warn_queue_wait=warn_queue_wait, priority=priority, retry_on_fail=retry_on_fail)
    if exclude:
        kwargs["exclude"] = set(exclude)
    if urgent:
        kwargs["urgent"] = urgent
    broadcast_to_subscribers(message, subscription_key, **kwargs)


# Sent as urgent phone notifications with MESH_URGENT_ALERTS=critical: warnings that call for action
# within minutes. Names as NWS and the SAME event table write them (compared case-insensitively).
URGENT_EVENTS = {
    "tornado warning", "severe thunderstorm warning", "flash flood warning", "extreme wind warning",
    "tsunami warning", "earthquake warning", "emergency action notification", "evacuation immediate",
    "civil danger warning", "hazardous materials warning", "nuclear power plant warning",
    "radiological hazard warning", "shelter in place warning",
}


def _urgent_notice(alert: dict):
    """The short urgent-notification text sent before a new alert's first message, or None."""
    if not _is_urgent(alert):
        return None
    return f"\u26a0\ufe0f URGENT: {str(alert.get('event')).strip()}. Details follow."


def _is_urgent(alert: dict) -> bool:
    """Should a new alert get an urgent phone notification first (MESH_URGENT_ALERTS)?"""
    mode = getattr(settings, "MESH_URGENT_ALERTS", "critical")
    event = str(alert.get("event") or "").strip().lower()
    if mode == "off" or not event or "test" in event:
        return False
    if event in URGENT_EVENTS:
        return True
    return mode == "all" and event.endswith(" warning")


def _alert_is_expired(alert: dict, now: datetime) -> bool:
    expires_raw = alert.get("expires") or alert.get("ends")
    if not expires_raw:
        return False
    try:
        expires = datetime.fromisoformat(str(expires_raw))
        if expires.tzinfo is None:
            expires = core.local_tz.localize(expires)
        return expires <= now
    except (TypeError, ValueError):
        return False


NWS_SOURCE = "NWS"


def _load_alert_list(path: str, now: datetime, default_source: str):
    """Active (non-expired) alerts from one source file, or None if the file is unreadable."""
    data = core.load_json(path)
    if data is None or not isinstance(data, list):
        return None
    alerts = []
    for alert in data:
        if not isinstance(alert, dict) or not alert.get("headline") or _alert_is_expired(alert, now):
            continue
        alerts.append(
            {
                "headline": alert["headline"],
                "locations": alert.get("locations"),
                "issued": alert.get("issued") or alert.get("sent"),
                "event": str(alert.get("event") or "").strip(),
                "source": alert.get("source") or default_source,
            }
        )
    return alerts


def load_active_alerts(now: datetime = None, readable: set = None):
    """Active alerts from NWS (internet), NOAA Weather Radio (RTL-SDR) and FEMA (local officials).

    Returns (alerts, nws_readable). alerts is None if neither source can be read. readable (a set,
    optional) gets the sources whose file could be read (a missing radio or FEMA file counts as
    read: that source has no alerts).
    """
    now = now or datetime.now(core.local_tz)
    nws = _load_alert_list(settings.WEATHER_ALERTS_FILE, now, NWS_SOURCE)
    same_path = getattr(settings, "SAME_ALERTS_FILE", None)
    same = _load_alert_list(same_path, now, "NOAA Weather Radio") if same_path and os.path.exists(same_path) else None
    fema_path = getattr(settings, "FEMA_ALERTS_FILE", None)
    fema = _load_alert_list(fema_path, now, "FEMA") if fema_path and os.path.exists(fema_path) else None
    if readable is not None:
        readable.update(src for src, data, path in ((NWS_SOURCE, nws, True), ("NOAA Weather Radio", same, same_path), ("FEMA", fema, fema_path))
                        if data is not None or not (path is True or (path and os.path.exists(path))))
    if nws is None and same is None and fema is None:
        return None, False
    return (nws or []) + (same or []) + (fema or []), nws is not None


ISSUE_TIME_TOLERANCE_SECONDS = 120


def _same_warning(a, b):
    """Require matching areas and issue minute. Missing evidence favors delivery."""
    if a["source"] == b["source"] or not a["event"] or a["event"].casefold() != b["event"].casefold():
        return False
    for alert in (a, b):
        codes = alert.get("locations")
        if not isinstance(codes, list) or not codes or not all(
            isinstance(code, str) and len(code) == 6 and code.isascii() and code.isdigit() for code in codes
        ):
            return False
    # The first digit marks part of a county (e.g. 1 = northwest). NWS lists whole counties
    # (0) while the radio may send a part, so compare the state and county digits only.
    if {code[1:] for code in a["locations"]} != {code[1:] for code in b["locations"]}:
        return False
    try:
        times = [datetime.fromisoformat(item["issued"].replace("Z", "+00:00")) for item in (a, b)]
    except (AttributeError, KeyError, TypeError, ValueError):
        return False
    # The radio gives the issue time to the minute and NWS to the second: allow that rounding.
    return all(t.tzinfo is not None for t in times) and abs((times[0] - times[1]).total_seconds()) < ISSUE_TIME_TOLERANCE_SECONDS


RADIO_SOURCE = "NOAA Weather Radio"


def _sent_source(headline: str) -> str:
    """Source of a sent headline. State saved before sources were recorded (2026-12-20) has none:
    radio headlines are recognised by their wording (noaa_same_receiver.make_alert), the rest
    count as NWS (kept while NWS cannot be read, the safe side)."""
    source = core.alert_sent_source.get(headline)
    if source:
        return source
    if headline.endswith(f"({RADIO_SOURCE})") or headline.startswith(f"{RADIO_SOURCE} Weekly Test"):
        return RADIO_SOURCE
    return NWS_SOURCE


def _prefer_nws(alerts):
    nws = [a for a in alerts if a["source"] == NWS_SOURCE]
    return [a for a in alerts if not any(_same_warning(a, other) for other in nws)]


def load_active_alert_headlines(now: datetime = None):
    """Set of active alert headlines (matching radio and internet reports combined), or None if unreadable."""
    alerts, _ = load_active_alerts(now)
    if alerts is None:
        return None
    return {a["headline"] for a in _prefer_nws(alerts)}


_unsaved_alerts = NoticeRetries()   # new alerts sent from memory only: sent again until saved
_new_alert_run_lock = threading.Lock()   # one run at a time (every minute, and on a new radio alert)
_radio_file_seen = None


def check_radio_alerts_file(now: datetime = None) -> None:
    """Every few seconds: when the NOAA Weather Radio alerts file changed, send new alerts now
    instead of at the next minute (the receiver writes a heard alert within a second)."""
    global _radio_file_seen
    path = getattr(settings, "SAME_ALERTS_FILE", None)
    if not path:
        return
    try:
        st = os.stat(path)
        key = (st.st_mtime_ns, st.st_size)
    except OSError:
        key = None
    if key == _radio_file_seen:
        return
    first = _radio_file_seen is None and key is not None
    _radio_file_seen = key
    if key is None or first:
        return   # gone, or the first look after startup (startup itself sends what is new)
    handle_new_alert_broadcast(now)


def handle_new_alert_broadcast(now: datetime = None) -> None:
    with _new_alert_run_lock:
        _handle_new_alert_broadcast(now)


def _handle_new_alert_broadcast(now: datetime = None) -> None:
    """Broadcast alerts that have not been sent yet. Runs every minute, and within seconds of a
    new NOAA Weather Radio alert (check_radio_alerts_file).

    The set of already-sent headlines is saved in dispatcher_state, so a restart
    or reboot does not re-send alerts everyone already received. When NWS and NOAA
    Weather Radio match on event, county and issue time (within 2 minutes), whichever arrives first is sent and the
    other is recorded as sent without broadcasting it again.
    """
    readable = set()
    alerts, nws_readable = load_active_alerts(now, readable)
    if alerts is None:
        _send_ended_notices()   # owed from before: they do not depend on the alert files
        return  # nothing readable: keep what we know, send nothing new

    by_headline = {a["headline"]: a for a in alerts}
    # NWS first, so if both sources are new at once the NWS wording is the one sent.
    ordered = sorted(by_headline.values(), key=lambda a: (a["source"] != NWS_SOURCE, a["headline"]))

    with core.broadcasted_alert_lock:
        sent = set(core.broadcasted_alert_headlines)
        # Durably sent: recorded before this run (only ever recorded once saved), plus this run's
        # sends that were saved. Held-back duplicates are checked against this alone, never
        # against each other (three sources reporting one warning must not vouch for each other).
        durable = set(sent)
        to_send, suppressed = [], []

        def original(headline):
            """Broadcast in its own right (not held back as a duplicate, earlier or this run)."""
            return headline not in core.alert_duplicate_of and all(a["headline"] != headline for a in suppressed)

        for alert in ordered:
            if alert["headline"] in sent:
                continue
            # The same warning from the other source: held back if that one is sent, or was sent
            # from memory and waits to go out again (then this one is not recorded either, below).
            # Only an original counts, never another held-back report: reports 90 seconds apart
            # must not chain (the third is outside the first's window and is a different warning).
            duplicate = any(
                (other["headline"] in sent or _unsaved_alerts.waiting(other["headline"]))
                and other["headline"] != alert["headline"] and original(other["headline"])
                and _same_warning(alert, other)
                for other in alerts
            )
            (suppressed if duplicate else to_send).append(alert)
            sent.add(alert["headline"])
            core.alert_sent_source[alert["headline"]] = alert["source"]

        if to_send:
            logging.info(f"Found {len(to_send)} new alert(s) to broadcast immediately.")
            sent_ts = (now or datetime.now(core.local_tz)).timestamp()
            for alert in to_send:
                headline = alert["headline"]
                if not _unsaved_alerts.ready(headline, sent_ts):
                    # Sent from memory earlier but not saved for delivery: waiting to send again.
                    sent.discard(headline)
                    core.alert_sent_source.pop(headline, None)
                    continue
                core.alert_sent_at[headline] = sent_ts
                with durable_sends() as saved:
                    _broadcast_to_subscribers_with_optional_wait_warning(
                        f"{get_alert_emoji(headline)} {headline}",
                        "alerts",
                        warn_queue_wait=False,
                        priority=True,
                        retry_on_fail=True,
                        urgent=_urgent_notice(alert),
                    )
                if saved.ok:
                    _unsaved_alerts.done(headline)
                    durable.add(headline)
                else:
                    # Only in memory: a restart could lose it. Not recorded as sent, so it goes out
                    # again (after a growing wait) until every copy is saved.
                    sent.discard(headline)
                    core.alert_sent_source.pop(headline, None)
                    core.alert_sent_at.pop(headline, None)
                    _unsaved_alerts.failed(headline, sent_ts)
        for alert in suppressed:
            # Recorded only if the matching report is recorded (saved for delivery). If that one is
            # waiting to be sent again, this one is not recorded: after a restart one of them still
            # goes out, never neither.
            match = next((o["headline"] for o in alerts
                          if o["headline"] in durable and o["headline"] != alert["headline"]
                          and original(o["headline"]) and _same_warning(alert, o)), None)
            if match:
                core.alert_duplicate_of[alert["headline"]] = match
                logging.info(f"Alert already sent from another source; not repeating: {alert['headline']}")
            else:
                sent.discard(alert["headline"])
                core.alert_sent_source.pop(alert["headline"], None)
                logging.info(f"Alert matches one waiting to be sent again; held back, not recorded: {alert['headline']}")

        # Forget alerts that are no longer active. While a source cannot be read, keep its entries
        # (we cannot tell whether they ended) rather than risk re-sending them; the others are
        # forgotten as usual (or the radio's weekly test, the same headline every week, was never
        # sent again during a long internet outage).
        updated = {h for h in sent if h in by_headline or _sent_source(h) not in readable}
        sources_before = dict(core.alert_sent_source)
        duplicates_before = dict(core.alert_duplicate_of)
        for h in list(core.alert_sent_source):
            if h not in updated:
                del core.alert_sent_source[h]
        for h in list(core.alert_duplicate_of):
            if h not in updated:
                del core.alert_duplicate_of[h]
        changed = (updated != core.broadcasted_alert_headlines or core.alert_sent_source != sources_before
                   or core.alert_duplicate_of != duplicates_before)
        core.broadcasted_alert_headlines.clear()
        core.broadcasted_alert_headlines.update(updated)
        snapshot = sorted(updated)
        for headline in list(core.alert_sent_at):
            if headline not in updated:
                del core.alert_sent_at[headline]
        times_snapshot = dict(core.alert_sent_at)
        sources_snapshot = dict(core.alert_sent_source)
        duplicates_snapshot = dict(core.alert_duplicate_of)
        ended_notices = _close_suppressions(updated, alerts) if nws_readable else []
        if ended_notices is None:
            ended_notices = []
        else:
            changed = True
        suppressed_snapshot = _suppressed_snapshot()

    if changed:
        with core.dispatcher_state_lock:
            if ended_notices:
                # Saved in the same write that drops the suppression: an "ended" notice is never
                # lost between the two (see _send_ended_notices).
                core.dispatcher_state["alert_ended_pending"] = (
                    list(core.dispatcher_state.get("alert_ended_pending") or []) + [list(n) for n in ended_notices])
            core.dispatcher_state["broadcasted_alert_headlines"] = snapshot
            core.dispatcher_state["alert_sent_at"] = times_snapshot
            core.dispatcher_state["alert_sent_source"] = sources_snapshot
            core.dispatcher_state["alert_duplicate_of"] = duplicates_snapshot
            core.dispatcher_state["alert_suppressed"] = suppressed_snapshot
            if to_send:
                # A new alert was just sent: the next reminder is due one interval from now.
                core.dispatcher_state["last_nws_alert_reminder"] = (now or datetime.now(core.local_tz)).isoformat()
            core.save_json(settings.DISPATCHER_STATE_FILE, core.dispatcher_state, durable=True)
    _send_ended_notices()


_unsaved_ended = NoticeRetries()


def _send_ended_notices() -> None:
    """Send the pending "alert ended" notices; each leaves the saved list only once it is saved
    for delivery. Not saved: sent from memory, and again later (NoticeRetries) until saved; a
    restart sends the rest. Runs with every new-alert check."""
    with core.dispatcher_state_lock:
        pending = [tuple(p) for p in core.dispatcher_state.get("alert_ended_pending") or []]
    if not pending:
        return
    done = set()
    for node_id, text in pending:
        key = ("ended", node_id, text)
        if not _unsaved_ended.ready(key):
            continue
        try:
            with durable_sends() as saved:
                send_meshtastic_message(text, destinationId=node_id, wantAck=True, retry_on_fail=True)
        except Exception as e:
            logging.error(f"Could not queue the alert-ended notice for {node_id}: {e}")
            _unsaved_ended.failed(key)
            continue
        if saved.ok:
            _unsaved_ended.done(key)
            done.add((node_id, text))
        else:
            _unsaved_ended.failed(key)
    if done:
        with core.dispatcher_state_lock:
            core.dispatcher_state["alert_ended_pending"] = [
                p for p in core.dispatcher_state.get("alert_ended_pending") or [] if tuple(p) not in done]
            core.save_json(settings.DISPATCHER_STATE_FILE, core.dispatcher_state, durable=True)


# ---- SUPPRESS / UNSUPPRESS: a member stops the repeats of the alerts active now -------------
# The first send of every alert still reaches everyone; NWS re-issues (new headline) count as
# new alerts. When a suppressed alert ends, the member gets one "ended" message.


def _alert_label(headline: str, event: str = "") -> str:
    return (event or "").strip() or headline


def _suppressed_snapshot() -> Dict[str, Any]:
    """Saveable copy of core.alert_suppressed (caller holds broadcasted_alert_lock)."""
    return {h: {"event": e.get("event", ""), "nodes": sorted(e.get("nodes") or ())}
            for h, e in core.alert_suppressed.items() if e.get("nodes")}


def _save_suppressed(snapshot: Dict[str, Any]) -> None:
    with core.dispatcher_state_lock:
        core.dispatcher_state["alert_suppressed"] = snapshot
        core.save_json(settings.DISPATCHER_STATE_FILE, core.dispatcher_state, durable=True)


def _close_suppressions(active_headlines, alerts):
    """Forget suppressions of alerts no longer active (caller holds broadcasted_alert_lock).

    Returns [(node_id, text)] "ended" messages to send, or None if nothing changed. An alert
    whose event is still active under another headline (NWS re-issued it) was replaced, not
    ended: the new headline goes out to everyone as a new alert, so no "ended" message.
    """
    gone = [h for h in core.alert_suppressed if h not in active_headlines]
    if not gone:
        return None
    still_active_events = {a["event"].lower() for a in alerts if a.get("event")}
    with core.subscribers_lock:
        subscribers = dict(core.subscribers)
    notices = []
    for headline in gone:
        entry = core.alert_suppressed.pop(headline)
        event = entry.get("event") or ""
        if event and event.lower() in still_active_events:
            logging.info(f"Suppressed alert replaced by a newer issue; suppression dropped: {headline}")
            continue
        for node_id in sorted(entry.get("nodes") or ()):
            sub = subscribers.get(node_id) or {}
            if sub.get("alerts") and not sub.get("blocked"):
                notices.append((node_id, f"✅ Ended: {_alert_label(headline, event)} is no longer in effect."))
        logging.info(f"Suppressed alert ended; telling {len(entry.get('nodes') or ())} member(s): {headline}")
    return notices


def suppress_alerts_for(node_id: str, now: datetime = None):
    """Stop reminders of every alert active now for this member. Returns the labels covered."""
    now = now or datetime.now(core.local_tz)
    alerts, _ = load_active_alerts(now)
    events = {a["headline"]: a["event"] for a in (alerts or [])}
    with core.broadcasted_alert_lock:
        headlines = sorted(h for h in events if h in core.broadcasted_alert_headlines)
        for headline in headlines:
            entry = core.alert_suppressed.setdefault(headline, {"event": events[headline], "nodes": set()})
            entry["nodes"].add(node_id)
        snapshot = _suppressed_snapshot()
    if headlines:
        _save_suppressed(snapshot)
    return [_alert_label(h, events[h]) for h in headlines]


def unsuppress_alerts_for(node_id: str):
    """Turn this member's suppressed reminders back on. Returns the labels covered."""
    labels = []
    with core.broadcasted_alert_lock:
        for headline, entry in list(core.alert_suppressed.items()):
            if node_id in entry.get("nodes", ()):
                entry["nodes"].discard(node_id)
                labels.append(_alert_label(headline, entry.get("event", "")))
                if not entry["nodes"]:
                    del core.alert_suppressed[headline]
        snapshot = _suppressed_snapshot()
    if labels:
        _save_suppressed(snapshot)
    return sorted(labels)


def handle_periodic_weather_broadcasts(now: datetime, initial_broadcast: bool = False) -> None:
    with core.dispatcher_state_lock:
        last_sent_iso = core.dispatcher_state.get("last_weather_update")
    should_send_now = False
    if initial_broadcast:
        should_send_now = _has_time_elapsed(last_sent_iso, now, settings.WEATHER_UPDATE_INTERVAL_MINS)
    elif now.minute % settings.WEATHER_UPDATE_INTERVAL_MINS == 0:
        last_sent_time = datetime.fromisoformat(last_sent_iso) if last_sent_iso else datetime.min.replace(tzinfo=pytz.UTC)
        if (now - last_sent_time).total_seconds() > 60:
            should_send_now = True
    elif _has_time_elapsed(last_sent_iso, now, settings.WEATHER_UPDATE_INTERVAL_MINS + CATCH_UP_GRACE_MINS):
        # The scheduled minute was missed (restart, slow cycle): send now rather than skip.
        should_send_now = True
    if should_send_now:
        current_weather_data = core.load_json(settings.WEATHER_CURRENT_FILE)
        weather_line = current_weather_line(current_weather_data, now)
        if not weather_line:
            return
        logging.info("Broadcasting current weather update.")
        _broadcast_to_subscribers_with_optional_wait_warning(
            weather_line,
            "weather",
            warn_queue_wait=False,
        )
        with core.dispatcher_state_lock:
            core.dispatcher_state["last_weather_update"] = now.isoformat()
            core.save_json(settings.DISPATCHER_STATE_FILE, core.dispatcher_state, durable=True)


def handle_daily_forecasts(now: datetime) -> None:
    for time_str in settings.FORECAST_SEND_TIMES:
        try:
            broadcast_time = datetime.strptime(time_str, "%H:%M").time()
        except (TypeError, ValueError):
            logging.warning("Invalid forecast time %r; skipping", time_str)
            continue
        # Due from the scheduled minute until FORECAST_GRACE_MINS later, so a restart or a
        # slow cycle at the exact minute does not skip the day's forecast.
        minutes_since = (now.hour * 60 + now.minute) - (broadcast_time.hour * 60 + broadcast_time.minute)
        if not (0 <= minutes_since <= FORECAST_GRACE_MINS):
            continue
        with core.dispatcher_state_lock:
            last_sent_date_str = core.dispatcher_state.get(f"forecast_{time_str}_sent_date")
        if last_sent_date_str == str(now.date()):
            continue
        logging.info(f"Attempting to broadcast scheduled forecast for {time_str}.")
        forecast_data = core.load_json(settings.WEATHER_FORECAST_FILE)
        if not forecast_data or "periods" not in forecast_data:
            logging.warning(f"Forecast data not available for the {time_str} broadcast.")
            continue
        periods = forecast_data["periods"]
        is_morning = now.hour < 12
        if is_morning:
            period = _find_forecast_period(periods, now, is_daytime=True, target_date=now.date())
            p_name = period.get("name", "Today") if period else "Today"
        else:
            period = _find_forecast_period(periods, now, is_daytime=False, target_date=now.date())
            p_name = period.get("name", "Tonight") if period else "Tonight"
        if not period:
            period = _find_forecast_period(periods, now, is_daytime=None)
            p_name = period.get("name", "Forecast") if period else "Forecast"
        if not period:
            logging.warning(f"Could not find any relevant forecast period for {time_str} broadcast.")
            continue
        msg = _create_forecast_message(period)
        full_message = f"{core.PREFIX_FORECAST} {p_name}: {msg}."
        extra = sun_moon_line(now, evening=not is_morning)
        if extra:
            full_message += f" {extra}"
        _broadcast_to_subscribers_with_optional_wait_warning(
            full_message,
            "scheduled_daily_forecast",
            warn_queue_wait=False,
        )
        with core.dispatcher_state_lock:
            core.dispatcher_state[f"forecast_{time_str}_sent_date"] = str(now.date())
            core.save_json(settings.DISPATCHER_STATE_FILE, core.dispatcher_state, durable=True)


def handle_nws_alert_broadcasts(now: datetime) -> None:
    with core.dispatcher_state_lock:
        last_reminder_iso = core.dispatcher_state.get("last_nws_alert_reminder")
    missed = _has_time_elapsed(last_reminder_iso, now, settings.WEATHER_ALERT_INTERVAL_MINS + CATCH_UP_GRACE_MINS)
    if now.minute % settings.WEATHER_ALERT_INTERVAL_MINS == 0 or missed:
        with core.dispatcher_state_lock:
            last_sent_iso = core.dispatcher_state.get("last_nws_alert_reminder")
        last_sent_time = datetime.fromisoformat(last_sent_iso) if last_sent_iso else datetime.min.replace(tzinfo=pytz.UTC)
        if (now - last_sent_time).total_seconds() > 60:
            active_headlines = load_active_alert_headlines(now) or set()
            if not active_headlines:
                return
            # Remind only of alerts already sent, and not within one interval of their last send.
            # (The new-alert job runs in its own thread in the same second: without this, a new
            # alert went out twice, once as "new" and once as a "reminder".)
            min_gap = settings.WEATHER_ALERT_INTERVAL_MINS * 60 * 0.9
            now_ts = now.timestamp()
            with core.broadcasted_alert_lock:
                due = sorted(
                    h for h in active_headlines
                    if h in core.broadcasted_alert_headlines and now_ts - core.alert_sent_at.get(h, 0) >= min_gap
                )
                if due:
                    logging.info(f"Sending {len(due)} active NWS alert reminder(s).")
                for headline in due:
                    core.alert_sent_at[headline] = now_ts
                    _broadcast_to_subscribers_with_optional_wait_warning(
                        f"{get_alert_emoji(headline)} {headline}",
                        "alerts",
                        warn_queue_wait=False,
                        exclude=(core.alert_suppressed.get(headline) or {}).get("nodes"),
                    )
                times_snapshot = dict(core.alert_sent_at)
            with core.dispatcher_state_lock:
                core.dispatcher_state["last_nws_alert_reminder"] = now.isoformat()
                core.dispatcher_state["alert_sent_at"] = times_snapshot
                core.save_json(settings.DISPATCHER_STATE_FILE, core.dispatcher_state, durable=True)


def handle_custom_broadcasts(now: datetime) -> None:
    jobs = gb_db.load_dispatcher_jobs() or []
    if not isinstance(jobs, list):
        logging.warning("Dispatcher jobs table is not a valid list.")
        return

    jobs_modified = False
    for index, job in enumerate(jobs):
        if not job.get("enabled", False):
            continue

        is_active = False

        if "start_datetime" in job and job["start_datetime"]:
            try:
                start_dt = datetime.fromisoformat(job["start_datetime"])
                stop_dt = datetime.fromisoformat(job["stop_datetime"])
                if start_dt.tzinfo is None:
                    start_dt = core.local_tz.localize(start_dt)
                if stop_dt.tzinfo is None:
                    stop_dt = core.local_tz.localize(stop_dt)
                if start_dt <= now <= stop_dt:
                    is_active = True
            except (ValueError, KeyError, TypeError) as e:
                logging.warning(f"Skipping event job due to invalid datetime: {e} in job {job.get('name')}")
                continue
        else:
            try:
                day_map = {0: "MON", 1: "TUE", 2: "WED", 3: "THU", 4: "FRI", 5: "SAT", 6: "SUN"}
                today_str = day_map[now.weekday()]
                start_t = datetime.strptime(job["start_time"], "%H:%M").time()
                stop_t = datetime.strptime(job["stop_time"], "%H:%M").time()
                if today_str in job.get("days", []) and start_t <= now.time() <= stop_t:
                    is_active = True
            except (ValueError, KeyError, TypeError) as e:
                logging.warning(f"Skipping recurring job due to invalid time: {e} in job {job.get('name')}")
                continue

        if is_active:
            last_sent_iso = job.get("last_sent")
            interval_mins = job.get("interval_mins", 60)
            if _has_time_elapsed(last_sent_iso, now, interval_mins):
                content = job.get("content")
                if content:
                    logging.info(f"Sending custom broadcast for job '{job.get('name')}': {content}")
                    send_meshtastic_message(f"{core.PREFIX_SCHEDULED} {content}")

                    jobs[index]["last_sent"] = now.isoformat()
                    jobs_modified = True

    if jobs_modified:
        gb_db.replace_dispatcher_jobs(jobs)
