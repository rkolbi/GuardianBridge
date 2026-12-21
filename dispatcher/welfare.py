"""Welfare check ("Are you OK?") after a disaster.

An admin starts a check (mesh command WELFARE START, or the MAP Welfare tab). Every
subscriber gets a DM asking them to reply OK or HELP. Replies are tracked per check:
  OK / Y / YES  -> marked safe
  HELP [details] -> marked needs help, and a normal SOS is raised for them
  any SOS       -> marked needs help (the SOS runs as usual)
People who have not answered get one reminder; the check closes automatically after
WELFARE_AUTO_CLOSE_HOURS, and admins get a summary when it closes.
"""
import logging
import threading
import time

import gb_db
import settings
from . import core
from .messaging import NoticeRetries, send_meshtastic_message, send_once

_reminders = NoticeRetries()
# Last known open check, used only when the database cannot be read.
_check_lock = threading.RLock()
_known_check = None
_pending_help = set()


PREFIX_WELFARE = "\U0001FA7A"  # stethoscope
DEFAULT_QUESTION = "Welfare check: are you OK? Reply OK if you are safe, or HELP if you need help."
OK_STATUS, HELP_STATUS, PENDING_STATUS = "ok", "help", "pending"


def _name_of(node_id):
    with core.subscribers_lock:
        return core.subscribers.get(node_id, {}).get("name") or node_id


def _recipients(exclude=()):
    with core.subscribers_lock:
        return sorted(
            node_id
            for node_id, data in core.subscribers.items()
            if not data.get("blocked", False) and node_id not in set(exclude)
        )


def _send(text, node_id, check_id):
    send_meshtastic_message(f"{PREFIX_WELFARE} {text}", destinationId=node_id, wantAck=True, priority=False,
                             _scope=f"welfare:{check_id}")


def _reply(text, node_id):
    send_meshtastic_message(f"{core.PREFIX_BOT_RESPONSE} {text}", destinationId=node_id, wantAck=True, priority=True)


def start_welfare_check(started_by, message=None):
    """Start a check for every subscriber (except the person starting it). Returns (check_id, count)."""
    question = (message or "").strip() or DEFAULT_QUESTION
    if "OK" not in question.upper():
        question = f"{question} Reply OK if you are safe, or HELP if you need help."
    recipients = _recipients(exclude={started_by})
    check_id = gb_db.create_welfare_check(started_by, question, recipients)
    global _known_check
    with _check_lock:
        _known_check = ({"id": check_id}, set(recipients))
    logging.warning(f"Welfare check {check_id} started by {started_by} for {len(recipients)} subscriber(s).")
    for node_id in recipients:
        # Normal (not priority) queue: an SOS always goes out before welfare messages.
        _send(question, node_id, check_id)
    return check_id, len(recipients)


def _open_response(node_id):
    global _known_check
    try:
        check = gb_db.get_open_welfare_check()
        if not check:
            with _check_lock:
                _known_check = None
            return None, None
        response = gb_db.get_welfare_response(check["id"], node_id)
        # Refresh membership for outage handling, including after a restart.
        members = {r["node_id"] for r in gb_db.list_welfare_responses(check["id"])}
        with _check_lock:
            _known_check = (check, members)
        return check, response
    except Exception:
        logging.exception("Could not read welfare check")
        with _check_lock:
            known = _known_check
            if known and node_id in known[1]:
                return known[0], {"status": PENDING_STATUS}
        return None, None


def handle_welfare_ok(node_id):
    """OK / Y / YES from someone not in an SOS. Returns True if it answered a welfare check."""
    check, response = _open_response(node_id)
    if not response:
        return False
    if response["status"] == HELP_STATUS:
        _reply("You are marked as needing help. Send CLEAR if you are now safe.", node_id)
        return True
    if response["status"] == "resolved":
        _reply("Your previous request for help was cleared.", node_id)
        return True
    if gb_db.set_welfare_response(check["id"], node_id, OK_STATUS):
        logging.info(f"Welfare check {check['id']}: {node_id} is OK.")
        _reply("Thank you. You are marked safe.", node_id)
    elif response["status"] == OK_STATUS:
        _reply("You are already marked safe.", node_id)
    else:
        _reply("Response not recorded. Check current welfare status.", node_id)
    return True


def intercept_help(node_id, text):
    """HELP with optional details raises an SOS for a member in an open check."""
    words = (text or "").strip().lower().rstrip("!.?").split()
    if not words or words[0] != "help":
        return False
    check, response = _open_response(node_id)
    if not response:
        return False
    logging.warning("Welfare check %s: %s needs HELP. Raising SOS.", check["id"], node_id)
    from .sos import handle_sos_alert

    # Create the incident first. If creation raises, leave the response pending so
    # another HELP can retry. SOS creation itself handles a failed database write.
    if not handle_sos_alert(node_id, "SOS", "Welfare check: needs help" if len(words) == 1 or words == ["help", "me"]
                            else "Welfare check: " + text.strip()):
        return False
    _mark_help(check["id"], node_id)
    return True


def _mark_help(check_id, node_id):
    try:
        gb_db.set_welfare_response(check_id, node_id, HELP_STATUS)
    except Exception:
        with _check_lock:
            _pending_help.add((check_id, node_id))
        logging.exception("Could not record welfare HELP for %s; SOS remains active", node_id)
    else:
        with _check_lock:
            _pending_help.discard((check_id, node_id))


def note_sos_from(node_id):
    """Someone in an open welfare check sent an SOS: mark them as needing help."""
    check, response = _open_response(node_id)
    if response:
        _mark_help(check["id"], node_id)


def summarize(check_id, max_names=4):
    responses = gb_db.list_welfare_responses(check_id)
    groups = {OK_STATUS: [], HELP_STATUS: [], PENDING_STATUS: []}
    for r in responses:
        groups.setdefault(r["status"], []).append(r["node_id"])

    def names(ids):
        shown = ", ".join(_name_of(n) for n in ids[:max_names])
        return shown + (f" +{len(ids) - max_names}" if len(ids) > max_names else "")

    parts = [f"{len(groups[OK_STATUS])} OK"]
    if groups[HELP_STATUS]:
        parts.append(f"{len(groups[HELP_STATUS])} HELP ({names(groups[HELP_STATUS])})")
    else:
        parts.append("0 HELP")
    if groups.get("resolved"):
        parts.append(f"{len(groups['resolved'])} resolved ({names(groups['resolved'])})")
    if groups[PENDING_STATUS]:
        parts.append(f"{len(groups[PENDING_STATUS])} no answer ({names(groups[PENDING_STATUS])})")
    else:
        parts.append("0 no answer")
    return f"Welfare check #{check_id} of {len(responses)}: " + ", ".join(parts) + "."


def end_welfare_check(closed_by, reason=None):
    """Close the open check and send the summary to admins. Returns the summary or None."""
    check = gb_db.get_open_welfare_check()
    if not check:
        return None
    global _known_check
    with core.mesh_scope_lock:
        if not gb_db.close_welfare_check(check["id"], closed_by):
            return None
    with _check_lock:
        _known_check = None
    summary = summarize(check["id"])
    if reason:
        summary += f" ({reason})"
    logging.warning(f"Welfare check {check['id']} closed by {closed_by}: {summary}")
    try:
        from .health import notify_admins

        notify_admins(
            f"welfare_end:{check['id']}",
            summary,
            email_subject=f"[GuardianBridge] Welfare check #{check['id']} results",
            email_body=_email_report(check["id"], summary),
            force=True,
            exclude_mesh={closed_by},
        )
    except Exception as e:
        logging.error(f"Could not send welfare summary to admins: {e}")
    return summary


def _email_report(check_id, summary):
    lines = [summary, ""]
    for r in gb_db.list_welfare_responses(check_id):
        status = {"ok": "OK", "help": "NEEDS HELP", "resolved": "HELP RESOLVED", "pending": "no answer"}.get(r["status"], r["status"])
        if r.get("resolved_at"):
            status += f" by {r.get('resolved_by') or 'unknown'} at {time.strftime('%Y-%m-%d %H:%M %Z', time.localtime(r['resolved_at']))}"
        lines.append(f"{_name_of(r['node_id'])} ({r['node_id']}): {status}")
    return "\n".join(lines)


def run_welfare_tasks(now=None):
    """Periodic: one reminder to people who have not answered; auto-close old checks."""
    check = gb_db.get_open_welfare_check()
    with _check_lock:
        pending_help = list(_pending_help)
    for check_id, node_id in pending_help:
        # A cleared SOS must not be marked as needing help by a delayed retry.
        from .sos import _active_sos_entries_for
        if not check or check["id"] != check_id or not _active_sos_entries_for(node_id):
            with _check_lock:
                _pending_help.discard((check_id, node_id))
        else:
            _mark_help(check_id, node_id)
    if not check:
        return
    now_ts = time.time()
    close_after = max(1, int(getattr(settings, "WELFARE_AUTO_CLOSE_HOURS", 24))) * 3600
    if now_ts - check["started_at"] > close_after:
        end_welfare_check("auto", reason="closed automatically")
        return
    remind_after = int(getattr(settings, "WELFARE_REMIND_MINS", 30)) * 60
    if remind_after <= 0 or now_ts - check["started_at"] < remind_after:
        return
    pending = [
        r["node_id"]
        for r in gb_db.list_welfare_responses(check["id"])
        if r["status"] == PENDING_STATUS and not r.get("reminded_at")
    ]
    if not pending:
        return
    logging.info(f"Welfare check {check['id']}: reminding {len(pending)} subscriber(s) who have not answered.")
    for node_id in pending:
        # One at a time, each reminder saved together with its mark (messaging.send_once): a
        # failure for one member never skips the others or loses theirs.
        send_once(("welfare", check["id"], node_id), _reminders,
                  lambda n=node_id: _send(f"Reminder: {check['message']}", n, check["id"]),
                  lambda n=node_id: gb_db.mark_welfare_reminded(check["id"], [n]))


def cmd_welfare(sender, args):
    """Mesh command: WELFARE START [message] | WELFARE STATUS | WELFARE END (admins)."""
    from .commands import is_admin

    if not is_admin(sender):
        return "Welfare checks can only be started by an admin."
    words = (args or "").strip().split(None, 1)
    action = words[0].lower() if words else "status"
    rest = words[1] if len(words) > 1 else ""
    if action == "start":
        check_id, count = start_welfare_check(sender, rest)
        return f"Welfare check #{check_id} sent to {count} subscriber(s). WELFARE STATUS for results, WELFARE END to close."
    if action in ("end", "stop", "close"):
        summary = end_welfare_check(sender)
        return f"Closed. {summary}" if summary else "No welfare check is open."
    check = gb_db.get_open_welfare_check()
    if check:
        return summarize(check["id"])
    latest = gb_db.get_latest_welfare_check()
    if latest:
        return f"No check open. Last: {summarize(latest['id'])} Start one with WELFARE START."
    return "No welfare checks yet. Start one with WELFARE START [message]."
