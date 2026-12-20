"""Personal safety timer: "check on me in N minutes".

A member going out (checking on a neighbour, clearing a road, fetching supplies) sends
TIMER <minutes> [note]. If they have not sent BACK by then:
  - SAFETY_TIMER_REMIND_MINS before the end: a reminder to them;
  - at the end: a message to them and an admin notice (note, last known position);
  - SAFETY_TIMER_SOS_AFTER_MINS later (0 = never): an SOS is raised for them, so responders, MOP
    and the SOS escalation take over. The timer ends there.
BACK (or TIMER OFF) ends it; TIMER alone tells the time left; their own SOS ends it too.
Timers are kept in the database (table safety_timers), so a restart does not lose them.
"""
import logging
import time
from datetime import datetime

import gb_db
import settings
from . import core
from .messaging import NoticeRetries, send_meshtastic_message, send_once

MIN_MINUTES, MAX_MINUTES = 5, 24 * 60
SOS_RETRY_SECONDS = 90   # an SOS attempt that has not opened the SOS by then is made again
OFF_WORDS = {"off", "stop", "cancel", "end", "done", "back"}


def _remind_mins():
    return max(0, int(getattr(settings, "SAFETY_TIMER_REMIND_MINS", 10)))


def _sos_after_mins():
    return max(0, int(getattr(settings, "SAFETY_TIMER_SOS_AFTER_MINS", 15)))


def _clock(ts, now_ts=None):
    t = datetime.fromtimestamp(ts, core.local_tz)
    same_day = now_ts is None or t.date() == datetime.fromtimestamp(now_ts, core.local_tz).date()
    return t.strftime("%-I:%M %p" if same_day else "%a %-I:%M %p")


def _left(seconds):
    minutes = max(0, round(seconds / 60))
    return f"{minutes} min" if minutes < 90 else f"{minutes // 60} h {minutes % 60} min"


def _dm(node_id, text):
    send_meshtastic_message(f"{core.PREFIX_BOT_RESPONSE} {text}", destinationId=node_id, wantAck=True, priority=True)


def _what_happens():
    after = _sos_after_mins()
    return ("the admins are alerted" + (f", and {after} min later an SOS is raised for you" if after else ""))


def cmd_timer(sender, args):
    """TIMER <minutes> [note] | TIMER | TIMER OFF"""
    words = str(args or "").split(None, 1)
    now_ts = time.time()
    if not words:
        timer = gb_db.get_safety_timer(sender)
        if not timer:
            return ("No safety timer running. TIMER <minutes> [note] starts one, e.g. TIMER 60 checking the creek road. "
                    "If you don't send BACK in time, " + _what_happens() + ".")
        late = now_ts - timer["due_at"]
        when = f"ran out {_left(late)} ago" if late > 0 else f"ends at {_clock(timer['due_at'], now_ts)} ({_left(-late)} left)"
        return f"Safety timer {when}. Send BACK when you're safe, or TIMER <minutes> for more time."
    if words[0].lower() in OFF_WORDS:
        return cmd_back(sender, "")
    try:
        minutes = int(words[0])
    except ValueError:
        return "TIMER <minutes> [note], e.g. TIMER 60 checking the creek road. TIMER OFF ends it."
    if not MIN_MINUTES <= minutes <= MAX_MINUTES:
        return f"Safety timer: {MIN_MINUTES} to {MAX_MINUTES} minutes."
    note = words[1].strip() if len(words) > 1 else ""
    restarted = gb_db.get_safety_timer(sender) is not None
    due = gb_db.set_safety_timer(sender, minutes, note, now_ts)
    logging.info(f"Safety timer {'restarted' if restarted else 'started'} by {sender}: {minutes} min, note '{note[:60]}'.")
    return (f"Safety timer {'reset' if restarted else 'set'}: send BACK by {_clock(due, now_ts)}. If you don't, "
            f"{_what_happens()}." + (f" Note: {note[:80]}" if note else ""))


def cmd_back(sender, args):
    timer = gb_db.get_safety_timer(sender)
    if not gb_db.end_safety_timer(sender):
        with core.active_sos_nodes_lock:
            in_sos = sender in core.active_sos_nodes
        if in_sos:   # e.g. their timer ran out and raised it: BACK does not end an SOS
            return "No safety timer is running, but your SOS is still open. If you're safe, send CLEAR."
        return "No safety timer was running."
    logging.info(f"Safety timer ended by {sender} (BACK).")
    with core.active_sos_nodes_lock:
        in_sos = sender in core.active_sos_nodes
    try:
        in_sos = in_sos or gb_db.node_has_active_sos(sender)   # saved, maybe not yet in memory
    except Exception as e:
        logging.error(f"Could not check for an open SOS from {sender}: {e}")
    if timer and timer.get("overdue_at"):
        try:
            from .health import notify_admins

            notify_admins(f"safety_timer_back:{sender}", f"{_name(sender)} is back (safety timer ended, it had run out).",
                          force=True)
        except Exception as e:
            logging.error(f"Could not tell admins that {sender} is back: {e}")
    if in_sos:   # the timer raised it just before BACK arrived: BACK does not end an SOS
        return "Safety timer ended, but your SOS is open. If you're safe, send CLEAR."
    return "Welcome back. Safety timer ended."


def end_for_sos(node_id):
    """The member sent an SOS: that takes over from their timer."""
    try:
        if gb_db.end_safety_timer(node_id):
            logging.info(f"Safety timer of {node_id} ended: they sent an SOS.")
    except Exception as e:
        logging.error(f"Could not end the safety timer of {node_id}: {e}")


def _name(node_id):
    from .sos import _name_of

    name = _name_of(node_id)
    return name if name == node_id else f"{name} ({node_id})"


def _where(node_id):
    from .sos import _best_known_position, _location_text

    where = _location_text(*_best_known_position(node_id))
    return f"Last known position: {where}." if where else "No known position."


def run_safety_timers(now=None):
    """Periodic (every minute): reminders, overdue notices and the SOS for each running timer."""
    now_ts = now.timestamp() if now is not None else time.time()
    for t in gb_db.list_safety_timers():
        node, started, due = t["node_id"], t["started_at"], t["due_at"]
        try:
            _step(t, node, started, due, now_ts)
        except Exception as e:
            logging.error(f"Safety timer of {node}: {e}", exc_info=True)


_notices = NoticeRetries()   # reminder / "ran out" notices not saved yet (this run only)


def _step(t, node, started, due, now_ts):
    remind = _remind_mins() * 60
    if remind and not t["reminded_at"] and t["minutes"] * 60 > remind and due - remind <= now_ts < due:
        # The reminder and its mark are saved together (see messaging.send_once).
        send_once((node, started, "reminded_at"), _notices,
                  lambda: _dm(node, f"Your safety timer ends at {_clock(due, now_ts)}. Send BACK if you're safe, or TIMER <minutes> for more time."),
                  lambda: gb_db.mark_safety_timer(node, "reminded_at", started, now_ts), now_ts)
    if now_ts < due:
        return
    note = f" Note: \"{t['note'][:100]}\"." if t["note"] else ""
    after = _sos_after_mins()
    overdue_at = t["overdue_at"]
    if not overdue_at:
        # The "ran out" notices (member and admins) and the overdue mark are saved together. If
        # the database cannot, they go out from memory now and again later until saved; the SOS
        # clock still runs from the first attempt, so database trouble never delays the SOS.
        key = (node, started, "overdue_at")
        first = _notices.first(key, now_ts)
        if _notices.ready(key, now_ts):
            logging.warning(f"Safety timer of {node} ran out (set {t['minutes']} min at {_clock(started, now_ts)}).")
            from .health import notify_admins

            def tell():
                _dm(node, "Your safety timer ran out. Send BACK now if you're safe" +
                    (f", or an SOS is raised for you in {after} min." if after else "."))
                notify_admins(
                    f"safety_timer:{node}",
                    f"Safety timer ran out: {_name(node)} set {t['minutes']} min at {_clock(started, now_ts)} and has not sent BACK."
                    f"{note} {_where(node)}" + (f" An SOS is raised in {after} min unless they answer." if after else ""),
                    force=True,
                )

            send_once(key, _notices, tell, lambda: gb_db.mark_safety_timer(node, "overdue_at", started, first),
                      now_ts, first)
        overdue_at = first
    # Counted from when they were told it ran out (after a dispatcher restart that can be later
    # than the due time): they always get the full SOS_AFTER minutes to answer.
    if not after or now_ts < max(due, overdue_at) + after * 60:
        return
    with core.active_sos_nodes_lock:
        already = node in core.active_sos_nodes
    if already:
        # Their SOS is open (an earlier attempt got that far before the dispatcher stopped, or
        # they sent one themselves): the SOS has taken over from the timer.
        gb_db.end_safety_timer_run(node, started)
        return
    # sos_at marks the attempt; while the timer row exists it is retried after SOS_RETRY_SECONDS
    # (failed, or the dispatcher stopped mid-way). BACK deletes the row, so nothing revives it.
    if not gb_db.claim_safety_timer_sos(node, started, now_ts, SOS_RETRY_SECONDS):
        return
    logging.warning(f"Safety timer of {node}: no BACK {after} min after it ran out. Raising SOS"
                    + (" (trying again)." if t["sos_at"] else "."))
    from .sos import handle_sos_alert

    try:
        handle_sos_alert(node, "SOS", f"Safety timer ran out {_left(now_ts - due)} ago, no answer.{note}".strip(),
                         from_safety_timer=True, timer_started=started)
    except Exception as e:
        logging.error(f"Safety timer of {node}: raising the SOS failed ({e}); trying again in "
                      f"{SOS_RETRY_SECONDS} s.", exc_info=True)
        return
    with core.active_sos_nodes_lock:
        raised = node in core.active_sos_nodes
    if raised:
        gb_db.end_safety_timer_run(node, started)
    elif not gb_db.safety_timer_run_exists(node, started):
        logging.info(f"Safety timer of {node}: they sent BACK while the SOS was being raised; no SOS.")
    else:
        logging.error(f"Safety timer of {node}: no SOS is open after raising it; trying again in {SOS_RETRY_SECONDS} s.")
